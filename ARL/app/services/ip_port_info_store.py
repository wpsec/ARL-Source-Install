"""端口扫描结果的有界存储和兼容读取。"""

import copy
import logging
import uuid

from bson import BSON
from bson.objectid import ObjectId
from pymongo import ASCENDING

from app import utils


_INLINE_DOCUMENT_LIMIT = 10 * 1024 * 1024
_PORT_CHUNK_LIMIT = 15 * 1024 * 1024
_PORT_CHUNK_MAX_ITEMS = 500
_WRITE_BATCH_SIZE = 500
_WRITE_BATCH_BYTES = 12 * 1024 * 1024
_COLLECTIONS = {
    "ip": ("ip_port_info", "task_id"),
    "asset_ip": ("asset_ip_port_info", "scope_id"),
}
_INDEXES_READY = set()
_logger = logging.getLogger(__name__)


def _collection_config(collection_name):
    try:
        return _COLLECTIONS[collection_name]
    except KeyError as exc:
        raise ValueError("unsupported IP result collection") from exc


def _ensure_indexes(collection_name, utils_module):
    side_name, owner_field = _collection_config(collection_name)
    if side_name in _INDEXES_READY:
        return

    side_collection = utils_module.conn_db(side_name)
    side_collection.create_index(
        [("revision", ASCENDING), ("chunk_index", ASCENDING)],
        unique=True,
        name="{}_revision_chunk".format(side_name),
    )
    side_collection.create_index(
        [(owner_field, ASCENDING), ("ip", ASCENDING)],
        name="{}_owner_ip".format(side_name),
    )
    _INDEXES_READY.add(side_name)


def _bson_size(document):
    payload = dict(document)
    payload.setdefault("_id", ObjectId())
    return len(BSON.encode(payload))


def _port_chunks(side_fields, port_info):
    current = []
    chunk_index = 0
    base_document = dict(side_fields)
    base_document.update({"chunk_index": chunk_index, "port_info": []})
    current_size = _bson_size(base_document)

    for port in port_info:
        if not isinstance(port, dict):
            raise ValueError("port records must be objects")
        element_size = 2 + len(str(len(current))) + len(BSON.encode(port))
        if current and (
            len(current) >= _PORT_CHUNK_MAX_ITEMS
            or current_size + element_size > _PORT_CHUNK_LIMIT
        ):
            chunk_document = dict(side_fields)
            chunk_document.update({"chunk_index": chunk_index, "port_info": current})
            if _bson_size(chunk_document) > _PORT_CHUNK_LIMIT:
                raise ValueError("port chunk exceeds the bounded MongoDB document size")
            yield chunk_index, current
            chunk_index += 1
            current = []
            base_document["chunk_index"] = chunk_index
            current_size = _bson_size(base_document)
            element_size = 2 + len(str(len(current))) + len(BSON.encode(port))
        if current_size + element_size > _PORT_CHUNK_LIMIT:
            raise ValueError("single port record exceeds the bounded MongoDB document size")
        current.append(copy.deepcopy(port))
        current_size += element_size

    if current:
        chunk_document = dict(side_fields)
        chunk_document.update({"chunk_index": chunk_index, "port_info": current})
        if _bson_size(chunk_document) > _PORT_CHUNK_LIMIT:
            raise ValueError("port chunk exceeds the bounded MongoDB document size")
        yield chunk_index, current


def write_ip_document(collection_name, query, document, upsert=True, utils_module=None):
    """保存完整 IP 结果；端口数组过大时先分块落库，再切换主记录引用。"""
    utils_module = utils_module or utils
    side_name, owner_field = _collection_config(collection_name)
    parent_collection = utils_module.conn_db(collection_name)
    parent = dict(document or {})
    parent.pop("_id", None)
    parent.pop("_port_info_storage", None)
    ports_present = "port_info" in parent
    ports = parent.get("port_info") if isinstance(parent.get("port_info"), list) else []

    old = parent_collection.find_one(
        query,
        {"_id": 1, "_port_info_storage.revision": 1},
    )
    old_storage = (old or {}).get("_port_info_storage") or {}
    old_revision = str(old_storage.get("revision") or "").strip()

    externalize = bool(ports) and _bson_size(parent) > _INLINE_DOCUMENT_LIMIT
    revision = ""
    side_collection = utils_module.conn_db(side_name)
    if externalize:
        _ensure_indexes(collection_name, utils_module)
        owner_value = query.get(owner_field, parent.get(owner_field))
        ip_value = query.get("ip", parent.get("ip"))
        if not owner_value or not ip_value:
            raise ValueError("IP result storage requires its owner and IP keys")
        revision = uuid.uuid4().hex
        side_fields = {
            owner_field: owner_value,
            "ip": ip_value,
            "revision": revision,
        }
        pending = []
        pending_bytes = 0
        try:
            for chunk_index, chunk in _port_chunks(side_fields, ports):
                chunk_document = {
                    **side_fields,
                    "chunk_index": chunk_index,
                    "port_info": chunk,
                }
                chunk_size = _bson_size(chunk_document)
                if pending and (
                    len(pending) >= _WRITE_BATCH_SIZE
                    or pending_bytes + chunk_size > _WRITE_BATCH_BYTES
                ):
                    side_collection.insert_many(pending, ordered=True)
                    pending = []
                    pending_bytes = 0
                pending.append(chunk_document)
                pending_bytes += chunk_size
                if pending_bytes >= _WRITE_BATCH_BYTES:
                    side_collection.insert_many(pending, ordered=True)
                    pending = []
                    pending_bytes = 0
            if pending:
                side_collection.insert_many(pending, ordered=True)
        except Exception:
            try:
                side_collection.delete_many({"revision": revision})
            except Exception as cleanup_error:
                _logger.warning(
                    "clean incomplete IP port chunks failed revision:%s error:%s",
                    revision,
                    utils.safe_error_text(cleanup_error),
                )
            raise

        parent.pop("port_info", None)
        parent["_port_info_storage"] = {
            "version": 1,
            "revision": revision,
            "count": len(ports),
        }

    update = {"$set": parent}
    unset_fields = {}
    if externalize:
        unset_fields["port_info"] = ""
    elif ports_present or old_revision:
        unset_fields["_port_info_storage"] = ""
    if unset_fields:
        update["$unset"] = unset_fields

    try:
        result = parent_collection.update_one(query, update, upsert=upsert)
    except Exception:
        # 网络超时可能发生在服务端提交之后，保留新 revision 避免切断已提交的引用。
        raise

    if old_revision and old_revision != revision:
        side_collection.delete_many({"revision": old_revision})
    return result


def _query_chunks(collection_name, revisions, utils_module):
    side_name, _ = _collection_config(collection_name)
    if not revisions:
        return {}
    side_collection = utils_module.conn_db(side_name)
    port_map = {revision: [] for revision in revisions}
    for chunk in side_collection.find(
        {"revision": {"$in": revisions}},
        {"revision": 1, "chunk_index": 1, "port_info": 1},
    ).sort([("revision", 1), ("chunk_index", 1)]):
        revision = str(chunk.get("revision") or "")
        port_map.setdefault(revision, []).extend(chunk.get("port_info") or [])
    return port_map


def hydrate_ip_documents(collection_name, documents, utils_module=None):
    """把分页或批量读取的 IP 主记录恢复为完整 port_info 数组。"""
    utils_module = utils_module or utils
    items = list(documents or [])
    revisions = sorted({
        str(((item.get("_port_info_storage") or {}).get("revision") or "")).strip()
        for item in items
        if isinstance(item, dict) and isinstance(item.get("_port_info_storage"), dict)
    } - {""})
    port_map = _query_chunks(collection_name, revisions, utils_module)

    for item in items:
        if not isinstance(item, dict):
            continue
        item.pop("_external_port_info_match", None)
        for key in list(item):
            if key.startswith("_external_port_info_match_"):
                item.pop(key, None)
        storage = item.get("_port_info_storage")
        if not isinstance(storage, dict):
            continue
        revision = str(storage.get("revision") or "").strip()
        ports = port_map.get(revision, [])
        try:
            expected_count = int(storage.get("count", len(ports)) or 0)
        except (TypeError, ValueError):
            expected_count = len(ports)
        if len(ports) != expected_count:
            raise RuntimeError(
                "stored port data is incomplete for IP {}: expected {}, found {}".format(
                    item.get("ip", ""), expected_count, len(ports)
                )
            )
        item["port_info"] = ports
        item.pop("_port_info_storage", None)
    return items


def iter_hydrated_ip_documents(collection_name, documents, batch_size=200, utils_module=None):
    """分批恢复游标结果，限制导出和恢复流程的额外内存占用。"""
    batch = []
    for item in documents:
        batch.append(item)
        if len(batch) >= max(int(batch_size or 1), 1):
            yield from hydrate_ip_documents(collection_name, batch, utils_module=utils_module)
            batch = []
    if batch:
        yield from hydrate_ip_documents(collection_name, batch, utils_module=utils_module)


def _contains_port_filter(query):
    if not isinstance(query, dict):
        return False
    for key, value in query.items():
        if isinstance(key, str) and key.startswith("port_info."):
            return True
        if key in {"$and", "$or", "$nor"} and any(
            _contains_port_filter(item) for item in value or []
        ):
            return True
    return False


def _partition_port_query(query):
    parent_parts = []
    port_parts = []
    for key, value in (query or {}).items():
        if key == "$and":
            for clause in value or []:
                parent_part, port_part = _partition_port_query(clause)
                if parent_part:
                    parent_parts.append(parent_part)
                if port_part:
                    port_parts.append(port_part)
        elif key in {"$or", "$nor"} and _contains_port_filter({key: value}):
            raise ValueError("port filters inside OR/NOR expressions are not supported")
        elif isinstance(key, str) and key.startswith("port_info."):
            port_parts.append({key: value})
        else:
            parent_parts.append({key: value})
    return _combine_query(parent_parts), _combine_query(port_parts)


def _combine_query(parts):
    parts = [part for part in parts if part]
    if not parts:
        return {}
    if len(parts) == 1:
        return parts[0]
    return {"$and": parts}


def _port_filter_clauses(port_query):
    clauses = []
    for key, value in (port_query or {}).items():
        if key == "$and":
            for item in value or []:
                clauses.extend(_port_filter_clauses(item))
        else:
            clauses.append({key: value})
    return clauses


def query_ip_documents(collection_name, query, orderby_list, offset, limit, utils_module=None):
    """用有界 $lookup 保留外置端口数据的 Mongo 查询和分页语义。"""
    utils_module = utils_module or utils
    side_name, _ = _collection_config(collection_name)
    parent_query, port_query = _partition_port_query(query)
    port_clauses = _port_filter_clauses(port_query)
    pipeline = []
    if parent_query:
        pipeline.append({"$match": parent_query})

    for index, clause in enumerate(port_clauses):
        pipeline.append({
            "$lookup": {
                "from": side_name,
                "let": {"revision": "$_port_info_storage.revision"},
                "pipeline": [
                    {"$match": {"$expr": {"$eq": ["$revision", "$$revision"]}}},
                    {"$match": clause},
                    {"$project": {"_id": 1}},
                    {"$limit": 1},
                ],
                "as": "_external_port_info_match_{}".format(index),
            }
        })

    inline_query = _combine_query([parent_query, port_query])
    external_query = _combine_query([
        parent_query,
        {"_port_info_storage.revision": {"$exists": True}},
        *[
            {"_external_port_info_match_{}.0".format(index): {"$exists": True}}
            for index in range(len(port_clauses))
        ],
    ])
    pipeline.append({"$match": {"$or": [inline_query, external_query]}})
    pipeline.append({
        "$facet": {
            "items": ([{"$sort": dict(orderby_list)}] if orderby_list else [])
            + [{"$skip": int(offset)}, {"$limit": int(limit)}],
            "total": [{"$count": "count"}],
        }
    })

    result = list(utils_module.conn_db(collection_name).aggregate(pipeline, allowDiskUse=True))
    facet = result[0] if result else {}
    items = hydrate_ip_documents(
        collection_name,
        facet.get("items", []),
        utils_module=utils_module,
    )
    total = (facet.get("total") or [{}])[0].get("count", 0)
    return items, int(total or 0)


def delete_ip_port_data(collection_name, query, utils_module=None):
    """删除 IP 主记录时清理对应 revision，防止留下不可达端口块。"""
    utils_module = utils_module or utils
    side_name, _ = _collection_config(collection_name)
    parent = utils_module.conn_db(collection_name).find_one(
        query,
        {"_port_info_storage.revision": 1},
    )
    storage = (parent or {}).get("_port_info_storage") or {}
    revision = str(storage.get("revision") or "").strip()
    if revision:
        utils_module.conn_db(side_name).delete_many({"revision": revision})
