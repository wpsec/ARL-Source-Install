from bson import ObjectId
from flask import has_request_context, request

from app import utils
from app.utils.user import owned_resource_filter


SCOPE_RESULTS = {"asset_site", "asset_domain", "asset_ip", "asset_wih"}
OWNED_COLLECTIONS = {"task", "asset_scope", "result_set"}


def compatible_resource_ids(values):
    ids = {}
    for value in values:
        text = str(value)
        ids[text] = None
        if ObjectId.is_valid(text):
            object_id = ObjectId(text)
            ids[str(object_id)] = None
            ids[object_id] = None
    return list(ids)


def resource_access_filter(collection):
    if not has_request_context():
        return {}
    if collection in SCOPE_RESULTS:
        parent_collection, field = "asset_scope", "scope_id"
    elif collection not in OWNED_COLLECTIONS:
        from app.repositories.task_repository import TaskRepository
        if collection not in TaskRepository.RELATED_COLLECTIONS and collection not in {"ai_denoise_result", "task_stage_ledger"}:
            return {}
        parent_collection, field = "task", "task_id"
    cache = request.environ.setdefault("arl.resource_access", {})
    if "owner" not in cache:
        cache["owner"] = owned_resource_filter(utils.current_principal())
    owner_filter = cache["owner"]
    if not owner_filter:
        return {}
    if collection in OWNED_COLLECTIONS:
        return owner_filter

    if parent_collection not in cache:
        parents = utils.conn_db(parent_collection)
        records = parents.find(owner_filter, {"_id": 1})
        parent_ids = [record["_id"] for record in records]
        if parent_collection == "task":
            retained = utils.conn_db(TaskRepository.retained_result_owner_collection).find(owner_filter, {"_id": 1})
            retained_ids = [record["_id"] for record in retained]
            if retained_ids:
                # 实际任务仍存在时，以任务归属为准，保留凭证仅对已删除的任务有效。
                live_ids = set(parents.distinct("_id", {"_id": {"$in": retained_ids}}))
                parent_ids.extend(task_id for task_id in retained_ids if task_id not in live_ids)
        cache[parent_collection] = compatible_resource_ids(parent_ids)
    return {field: {"$in": cache[parent_collection]}}


def restrict_resource_query(collection, query):
    for field in ("task_id", "scope_id"):
        value = query.get(field)
        if isinstance(value, str):
            values = compatible_resource_ids([value])
        elif isinstance(value, dict) and set(value) == {"$in"}:
            values = compatible_resource_ids(value["$in"])
        else:
            continue
        if len(values) > 1:
            query = {**query, field: {"$in": values}}
    access_filter = resource_access_filter(collection)
    if access_filter and query:
        return {"$and": [query, access_filter]}
    return access_filter or query
