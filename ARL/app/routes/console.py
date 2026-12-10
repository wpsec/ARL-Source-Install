"""
控制台信息管理模块

功能说明：
- 获取系统设备信息
- 提供仪表盘聚合数据
- 用于系统监控和健康检查
"""
from collections import deque
from datetime import datetime, timedelta, timezone
import os
import re
import threading
import time

import psutil
from bson import ObjectId
from flask import request
from flask_restx import Namespace
from app.utils import get_logger, auth
from app.utils.device import human_size
from app import utils
from app.modules import ErrorMsg, TaskStatus
from app.utils.resource_access import resource_access_filter, restrict_resource_query
from . import ARLResource, conn
from .service import count_service_records

ns = Namespace('console', description="控制台信息")

logger = get_logger()
SYSTEM_MONITOR_LOCK = threading.Lock()
SYSTEM_MONITOR_HISTORY = deque(maxlen=360)
LAST_NET_IO_SAMPLE = {
    "timestamp": 0.0,
    "bytes_sent": 0,
    "bytes_recv": 0,
}
LOG_LINE_MAX_LENGTH = 320
DEFAULT_RECENT_LOG_LIMIT = 80
MAX_RECENT_LOG_LIMIT = 300
TASK_QUEUE_NAMES = ("arltask", "arlheavy", "arlip", "arlweb", "arlgithub")
DEEP_SCAN_QUEUE_NAMES = ("arltask", "arlheavy")

# 仪表盘扫描日志默认读取 worker 日志文件，可通过环境变量覆盖。
RECENT_SCAN_LOG_PATH = str(
    os.environ.get("ARL_DASHBOARD_SCAN_LOG_PATH", "/code/logs/arl_worker.log") or ""
).strip()
RECENT_SCAN_LOG_PATH_FALLBACK = "/code/arl_worker.log"

WORKER_LOG_TIME_RE = re.compile(
    r"^\[?(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?: [+\-]\d{4})?)\]?"
)
WORKER_LOG_LEVEL_RE = re.compile(r"\b(INFO|WARNING|WARN|ERROR|DEBUG|CRITICAL|CRIT)\b", re.IGNORECASE)

TASK_STATUS_TEXT_MAP = {
    "waiting": "等待中",
    "running": "运行中",
    "done": "已完成",
    "done_pending": "已完成(存在待处理积压)",
    "done_degraded": "已完成(收尾证据降级)",
    "stop": "已停止",
    "error": "执行异常",
}

TASK_TYPE_TEXT_MAP = {
    "domain": "域名任务",
    "ip": "IP任务",
    "risk_cruising": "风险巡航任务",
    "fofa": "FOFA任务",
    "asset_site_add": "站点添加任务",
    "asset_site_update": "站点更新任务",
    "asset_wih_update": "WIH更新任务",
}

TASK_STAGE_TEXT_MAP = {
    "domain_brute": "域名爆破",
    "dns_query_plugin": "域名查询插件",
    "arl_search": "ARL历史查询",
    "alt_dns": "DNS字典智能生成",
    "port_scan": "端口扫描",
    "ssl_cert": "SSL证书获取",
    "cert_query_plugin": "证书查询插件",
    "find_site": "站点识别",
    "npoc_service_detection": "服务识别",
    "poc_run": "PoC扫描",
    "weak_brute": "弱口令爆破",
    "findvhost": "Host碰撞",
    "waf_observe": "WAF观测",
    "waf_smart_skip": "智能跳过WAF",
    "afrog_scan": "afrog漏洞扫描",
    "wih_primary_scan": "WIH主扫描",
    "wih_urlfinder_extract": "URL候选提取",
    "wih_page_intel": "页面线索提取",
    "wih_api_doc": "API文档扫描",
    "wih_js_intel": "JS接口线索提取",
    "wih_urlfinder_sensitive": "URL二次敏感扫描",
    "wih_trufflehog_js": "JS密钥扫描",
    "wih_url_probe": "URL可达性探测",
    "search_engines": "搜索引擎调用",
    "ip_query_plugin": "IP查询插件",
    "fetch site": "站点采集",
    "domain site monitor": "站点监控",
    "send notify": "发送通知",
}

TASK_SCHEDULE_TYPE_FUTURE_SCAN = "future_scan"
TASK_SCHEDULE_TYPE_RECURRENT_SCAN = "recurrent_scan"
TASK_SCHEDULE_STATUS_SCHEDULED = "scheduled"


def _count_documents(collection: str, query=None) -> int:
    """
    统计集合文档数量（异常时返回 0）
    """
    try:
        return conn(collection).count_documents(restrict_resource_query(collection, query or {}))
    except Exception as e:
        logger.debug("count %s failed: %s", collection, e)
        return 0


def _count_active_tasks() -> int:
    """
    统计活跃任务数量：
    - 非终态（done/stop/error）都视为活跃
    - 覆盖 running/waiting 以及执行阶段状态（如 port_scan、find_site 等）
    """
    return _count_documents(
        "task",
        {
            "status": {
                "$nin": list(TaskStatus.TERMINAL)
            }
        },
    )


def _queue_time_candidate(timestamp, time_text):
    parsed_time = None
    if isinstance(time_text, datetime):
        try:
            parsed_time = time_text.timestamp()
            time_text = datetime.fromtimestamp(parsed_time).strftime("%Y-%m-%d %H:%M:%S")
        except (OverflowError, OSError, TypeError, ValueError):
            time_text = ""
    else:
        time_text = str(time_text or "").strip()
        if time_text:
            try:
                parsed_time = datetime.strptime(time_text, "%Y-%m-%d %H:%M:%S").timestamp()
            except (OverflowError, OSError, TypeError, ValueError):
                time_text = ""
    if timestamp is not None:
        try:
            numeric_ts = float(timestamp)
            display_time = datetime.fromtimestamp(numeric_ts).strftime("%Y-%m-%d %H:%M:%S")
            return numeric_ts, display_time
        except (OverflowError, OSError, TypeError, ValueError):
            pass
    if parsed_time is not None:
        return parsed_time, time_text
    return None


def _deep_scan_queue_name(item):
    deep_scan = item.get("deep_scan") if isinstance(item.get("deep_scan"), dict) else {}
    queue_name = str(deep_scan.get("queue") or item.get("dispatch_queue") or "arlheavy").strip()
    return queue_name if queue_name in DEEP_SCAN_QUEUE_NAMES else "arlheavy"


def _collect_oldest_queued_at_by_queue():
    """批量读取各队列的等待时间，限制数据库往返次数并包含 GitHub 任务。"""
    candidates = {queue_name: None for queue_name in TASK_QUEUE_NAMES}
    queue_names = list(TASK_QUEUE_NAMES)
    deep_queue_names = list(DEEP_SCAN_QUEUE_NAMES)
    queries = (
        (
            "task",
            {
                "status": "waiting",
                "$or": [
                    {"dispatch_queue": {"$in": queue_names}},
                    {"dispatch_queue": {"$exists": False}},
                    {"dispatch_queue": None},
                    {"dispatch_queue": ""},
                ],
            },
            {"_id": 0, "dispatch_queue": 1, "dispatch_ts": 1, "dispatch_time": 1},
            lambda item: str(item.get("dispatch_queue") or "arltask").strip(),
            lambda item: (item.get("dispatch_ts"), item.get("dispatch_time")),
        ),
        (
            "task",
            {
                "status": "deep_scan_pending",
                "deep_scan.status": "queued",
                "$or": [
                    {"deep_scan.queue": {"$in": deep_queue_names}},
                    {"deep_scan.queue": {"$exists": False}},
                    {"deep_scan.queue": None},
                    {"deep_scan.queue": ""},
                ],
            },
            {"_id": 0, "dispatch_queue": 1, "deep_scan.queue": 1,
             "deep_scan.dispatch_ts": 1, "deep_scan.queued_at": 1},
            _deep_scan_queue_name,
            lambda item: (
                (item.get("deep_scan") or {}).get("dispatch_ts"),
                (item.get("deep_scan") or {}).get("queued_at"),
            ),
        ),
        (
            "github_task",
            {"status": "waiting"},
            {"_id": 0, "dispatch_ts": 1, "dispatch_time": 1},
            lambda _item: "arlgithub",
            lambda item: (item.get("dispatch_ts"), item.get("dispatch_time")),
        ),
        (
            "icp_query_task",
            {"status": "queued"},
            {"_id": 0, "dispatch_ts": 1, "dispatch_time": 1, "created_at": 1},
            lambda _item: "arlweb",
            lambda item: (item.get("dispatch_ts"), item.get("dispatch_time") or item.get("created_at")),
        ),
    )

    for collection_name, query, projection, get_queue_name, get_time in queries:
        try:
            documents = conn(collection_name).find(query, projection)
            for item in documents:
                queue_name = get_queue_name(item)
                if queue_name not in candidates:
                    continue
                candidate = _queue_time_candidate(*get_time(item))
                if candidate and (candidates[queue_name] is None or candidate[0] < candidates[queue_name][0]):
                    candidates[queue_name] = candidate
        except Exception as exc:
            logger.warning("queue wait timestamp lookup failed collection=%s error=%s", collection_name, exc)

    return {
        queue_name: candidate[1] if candidate else ""
        for queue_name, candidate in candidates.items()
    }


def _queue_wait_seconds(queued_at):
    if not queued_at:
        return None
    try:
        queued_ts = datetime.strptime(str(queued_at), "%Y-%m-%d %H:%M:%S").timestamp()
    except (TypeError, ValueError):
        return None
    return max(int(time.time() - queued_ts), 0)


def _build_task_queue_metrics():
    """汇总 Broker ready 与 Celery reserved/active 数量。"""
    from app import celerytask

    broker_metrics, broker_ok = celerytask._get_broker_queue_metrics(TASK_QUEUE_NAMES)
    inspect_ok = False
    active_by_queue = {name: 0 for name in TASK_QUEUE_NAMES}
    reserved_by_queue = {name: 0 for name in TASK_QUEUE_NAMES}
    worker_queue_map = {}

    try:
        inspector = celerytask.celery.control.inspect(timeout=1.5)
        active_queues = inspector.active_queues()
        active_tasks = inspector.active()
        reserved_tasks = inspector.reserved()
        inspect_ok = all(isinstance(value, dict) for value in (active_queues, active_tasks, reserved_tasks))
        if inspect_ok:
            for worker_name, queue_items in active_queues.items():
                worker_queue_map[worker_name] = {
                    str(item.get("name") or "").strip()
                    for item in (queue_items or [])
                    if isinstance(item, dict) and str(item.get("name") or "").strip()
                }

            def count_tasks_by_queue(task_map, counts):
                for worker_name, tasks in task_map.items():
                    worker_queues = worker_queue_map.get(worker_name, set())
                    for task in tasks or []:
                        delivery_info = task.get("delivery_info") if isinstance(task, dict) else {}
                        routing_key = str((delivery_info or {}).get("routing_key") or "").strip()
                        if routing_key not in counts and len(worker_queues) == 1:
                            routing_key = next(iter(worker_queues))
                        if routing_key in counts:
                            counts[routing_key] += 1

            count_tasks_by_queue(active_tasks, active_by_queue)
            count_tasks_by_queue(reserved_tasks, reserved_by_queue)
    except Exception:
        logger.warning("queue worker inspection failed")

    oldest_queued_at_by_queue = _collect_oldest_queued_at_by_queue()
    queues = []
    for queue_name in TASK_QUEUE_NAMES:
        earliest_queued_at = oldest_queued_at_by_queue[queue_name]
        queues.append({
            "name": queue_name,
            "ready": (broker_metrics.get("message_count_map") or {}).get(queue_name)
            if broker_ok else None,
            "reserved": reserved_by_queue.get(queue_name) if inspect_ok else None,
            "active": active_by_queue.get(queue_name) if inspect_ok else None,
            "earliest_queued_at": earliest_queued_at,
            "earliest_wait_seconds": _queue_wait_seconds(earliest_queued_at),
        })

    return {
        "broker_ok": bool(broker_ok),
        "inspect_ok": bool(inspect_ok),
        "queues": queues,
    }


def _build_task_schedule_dashboard_counts() -> dict:
    """
    统计仪表盘计划任务数量。

    口径：
    - 周期下发：只要仍处于 scheduled，就一直计入仪表盘
    - 定时下发：下发前为 scheduled，触发后会变成 done，不再计入
    """
    recurrent_total = _count_documents(
        "task_schedule",
        {
            "status": TASK_SCHEDULE_STATUS_SCHEDULED,
            "schedule_type": TASK_SCHEDULE_TYPE_RECURRENT_SCAN,
        },
    )
    future_pending_total = _count_documents(
        "task_schedule",
        {
            "status": TASK_SCHEDULE_STATUS_SCHEDULED,
            "schedule_type": TASK_SCHEDULE_TYPE_FUTURE_SCAN,
        },
    )
    total = int(recurrent_total) + int(future_pending_total)
    return {
        "total": total,
        "recurrent_total": int(recurrent_total),
        "future_pending_total": int(future_pending_total),
    }


def _safe_float(value, default=0.0) -> float:
    """
    安全转 float，避免异常中断监控聚合。
    """
    try:
        if value is None:
            return float(default)
        return float(value)
    except Exception:
        return float(default)


def _build_risk_distribution():
    """
    构建漏洞风险分布（高危/中危/低危/信息）
    """
    risk_map = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0
    }
    try:
        pipeline = [
            {"$match": resource_access_filter("vuln")},
            {"$project": {"severity": {"$toLower": {"$ifNull": ["$severity", "info"]}}}},
            {"$group": {"_id": "$severity", "count": {"$sum": 1}}}
        ]
        for item in conn("vuln").aggregate(pipeline):
            level = str(item.get("_id", "")).strip().lower()
            count = int(item.get("count", 0))
            if level in risk_map:
                risk_map[level] += count
            else:
                risk_map["info"] += count
    except Exception as e:
        logger.debug("build risk distribution failed: %s", e)

    return [
        {"name": "高危", "value": risk_map["critical"] + risk_map["high"], "color": "#ef4444"},
        {"name": "中危", "value": risk_map["medium"], "color": "#f59e0b"},
        {"name": "低危", "value": risk_map["low"], "color": "#3b82f6"},
        {"name": "信息", "value": risk_map["info"], "color": "#64748b"},
    ]


def _count_daily_records(collection_name: str, day_start: datetime, day_end: datetime, day_key: str, primary_field="save_date") -> int:
    """
    统计单日记录数量：
    - 兼容时间字段为 `date` 与 `string`
    - 优先使用 primary_field（默认 save_date）
    - 当 primary_field 缺失时回退到 update_date，避免历史数据/迁移数据导致趋势全 0
    - 当 save_date/update_date 都缺失时，再回退到 `_id` 时间戳，兼容旧 site 数据
    """
    safe_day_key = re.escape(str(day_key or "").strip())
    if not safe_day_key:
        return 0

    def _missing_field_query(field_name: str):
        return {
            "$or": [
                {field_name: {"$exists": False}},
                {field_name: None},
                {field_name: ""},
            ]
        }

    def _field_daily_query(field_name: str):
        return {
            "$or": [
                {field_name: {"$type": "date", "$gte": day_start, "$lt": day_end}},
                {field_name: {"$type": "string", "$regex": "^{}".format(safe_day_key)}},
            ]
        }

    def _object_id_daily_query():
        # 旧版 site 记录没有 save_date/update_date，只能退回 ObjectId 生成时间估算所属日期。
        start_dt = day_start.astimezone() if day_start.tzinfo is None else day_start
        end_dt = day_end.astimezone() if day_end.tzinfo is None else day_end
        start_utc = start_dt.astimezone(timezone.utc)
        end_utc = end_dt.astimezone(timezone.utc)
        return {
            "_id": {
                "$gte": ObjectId.from_datetime(start_utc),
                "$lt": ObjectId.from_datetime(end_utc),
            }
        }

    primary_query = _field_daily_query(primary_field)
    primary_count = _count_documents(collection_name, primary_query)

    # primary_field 已命中时直接返回，避免与 update_date 双重统计。
    if primary_count > 0 or primary_field == "update_date":
        return int(primary_count)

    fallback_query = {
        "$and": [
            _missing_field_query(primary_field),
            _field_daily_query("update_date"),
        ]
    }
    fallback_count = _count_documents(collection_name, fallback_query)
    if fallback_count > 0:
        return int(primary_count) + int(fallback_count)

    object_id_fallback_query = {
        "$and": [
            _missing_field_query(primary_field),
            _missing_field_query("update_date"),
            _object_id_daily_query(),
        ]
    }
    object_id_fallback_count = _count_documents(collection_name, object_id_fallback_query)
    return int(primary_count) + int(fallback_count) + int(object_id_fallback_count)


def _build_asset_trend_7d(asset_collection="asset_site"):
    """
    构建最近 7 天资产与漏洞增长趋势（按日新增）。

    返回字段：
    - assets / vulns: 当日新增
    - assets_total / vulns_total: 截止当日累计（用于兼容需要累计曲线的场景）
    """
    now = datetime.now()
    start = (now - timedelta(days=6)).replace(hour=0, minute=0, second=0, microsecond=0)
    day_keys = [(start + timedelta(days=i)).strftime("%Y-%m-%d") for i in range(7)]
    asset_daily_map = {k: 0 for k in day_keys}
    vuln_daily_map = {k: 0 for k in day_keys}
    recent_asset_total = 0
    recent_vuln_total = 0

    for idx, day_key in enumerate(day_keys):
        day_start = start + timedelta(days=idx)
        day_end = day_start + timedelta(days=1)
        try:
            asset_count = _count_daily_records(asset_collection, day_start, day_end, day_key, primary_field="save_date")
            vuln_count = _count_daily_records("vuln", day_start, day_end, day_key, primary_field="save_date")
        except Exception as e:
            logger.debug("build daily trend failed(day=%s): %s", day_key, e)
            asset_count = 0
            vuln_count = 0

        asset_daily_map[day_key] = asset_count
        vuln_daily_map[day_key] = vuln_count
        recent_asset_total += asset_count
        recent_vuln_total += vuln_count

    asset_total = _count_documents(asset_collection)
    vuln_total = _count_documents("vuln")
    asset_base = max(asset_total - recent_asset_total, 0)
    vuln_base = max(vuln_total - recent_vuln_total, 0)

    trend = []
    curr_asset_total = asset_base
    curr_vuln_total = vuln_base
    for day_key in day_keys:
        daily_asset = int(asset_daily_map[day_key] or 0)
        daily_vuln = int(vuln_daily_map[day_key] or 0)
        curr_asset_total += daily_asset
        curr_vuln_total += daily_vuln
        trend.append({
            "name": day_key[-5:],
            "assets": daily_asset,
            "vulns": daily_vuln,
            "assets_total": curr_asset_total,
            "vulns_total": curr_vuln_total,
        })

    return trend


def _build_network_trend_6h():
    """
    构建最近 6 小时任务流量趋势（用于仪表盘折线）
    """
    now = datetime.now().replace(minute=0, second=0, microsecond=0)
    start = now - timedelta(hours=5)
    hour_keys = [(start + timedelta(hours=i)).strftime("%Y-%m-%d %H:00") for i in range(6)]
    hour_count_map = {k: 0 for k in hour_keys}

    try:
        pipeline = [
            {"$match": {"save_date": {"$gte": start}}},
            {"$project": {"hour": {"$dateToString": {"format": "%Y-%m-%d %H:00", "date": "$save_date"}}}},
            {"$group": {"_id": "$hour", "count": {"$sum": 1}}}
        ]
        for item in conn("task").aggregate(pipeline):
            hour_key = str(item.get("_id", ""))
            if hour_key in hour_count_map:
                hour_count_map[hour_key] = int(item.get("count", 0))
    except Exception as e:
        logger.debug("build network trend failed: %s", e)

    trend = []
    for hour_key in hour_keys:
        count = hour_count_map[hour_key]
        in_value = max(60, count * 180)
        out_value = max(30, int(in_value * 0.55))
        trend.append({
            "time": hour_key[-5:],
            "in": in_value,
            "out": out_value
        })

    return trend


def _truncate_text(value, max_len=LOG_LINE_MAX_LENGTH):
    text = str(value or "").strip()
    if len(text) <= max_len:
        return text
    return text[: max_len - 3] + "..."


def _parse_time_value(value):
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S"), value.timestamp()

    text = str(value or "").strip()
    if not text or text == "-":
        now = datetime.now()
        return now.strftime("%Y-%m-%d %H:%M:%S"), now.timestamp()

    formats = [
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
    ]
    for fmt in formats:
        try:
            parsed = datetime.strptime(text, fmt)
            return parsed.strftime("%Y-%m-%d %H:%M:%S"), parsed.timestamp()
        except Exception:
            continue

    now = datetime.now()
    return text, now.timestamp()


def _get_task_log_level(status):
    value = str(status or "").strip().lower()
    if value in ["error", "fail", "failed"]:
        return "ERROR"
    if value in ["stop", "stopped"]:
        return "WARN"
    if value in ["done", "success", "finished"] or value.startswith("done"):
        return "INFO"
    if value in ["waiting"]:
        return "WARN"
    return "INFO"


def _human_task_type(task_type):
    key = str(task_type or "").strip().lower()
    return TASK_TYPE_TEXT_MAP.get(key, key or "任务")


def _human_task_status(status):
    key = str(status or "").strip().lower()
    return TASK_STATUS_TEXT_MAP.get(key, key or "未知")


def _human_task_stage(stage):
    text = str(stage or "").strip()
    if not text:
        return "-"
    normalized = text.lower()
    if normalized in TASK_STATUS_TEXT_MAP:
        return TASK_STATUS_TEXT_MAP[normalized]
    if normalized in TASK_STAGE_TEXT_MAP:
        return TASK_STAGE_TEXT_MAP[normalized]
    return text


def _build_recent_task_summary_logs(limit=DEFAULT_RECENT_LOG_LIMIT):
    """
    构建最近扫描日志：展示扫描中阶段、最近完成情况与步骤耗时。
    """
    safe_limit = max(1, min(int(limit or DEFAULT_RECENT_LOG_LIMIT), MAX_RECENT_LOG_LIMIT))
    records = []
    seq = 0

    projection = {
        "_id": 1,
        "name": 1,
        "target": 1,
        "status": 1,
        "type": 1,
        "start_time": 1,
        "end_time": 1,
        "save_date": 1,
        "service": 1,
        "statistic": 1,
    }

    try:
        task_limit = max(24, safe_limit * 3)
        for task in conn("task").find(resource_access_filter("task"), projection).sort("_id", -1).limit(task_limit):
            task_name = _truncate_text(task.get("name", "未命名任务"), max_len=36)
            task_type_text = _human_task_type(task.get("type", ""))
            task_status = str(task.get("status", "")).strip()
            task_status_lower = task_status.lower()
            status_text = _human_task_status(task_status)
            stage_text = _human_task_stage(task_status)
            target_preview = _truncate_text(task.get("target", "-"), max_len=56)

            if task_status_lower in ["done", "done_pending", "done_degraded", "stop", "error"]:
                time_value = task.get("end_time") or task.get("save_date") or task.get("start_time")
            else:
                time_value = task.get("start_time") or task.get("save_date") or task.get("end_time")
            if str(time_value or "").strip() in ["", "-"]:
                try:
                    time_value = task.get("_id").generation_time
                except Exception:
                    pass

            display_time, ts_value = _parse_time_value(time_value)
            level = _get_task_log_level(task_status)

            if task_status_lower in ["done", "done_pending", "done_degraded"]:
                stat = task.get("statistic") or {}
                done_suffix = ""
                if task_status_lower == "done_pending":
                    done_suffix = "(存在待处理积压)"
                elif task_status_lower == "done_degraded":
                    done_suffix = "(收尾证据降级)"
                msg = "任务[{}]({}) 扫描完成{}，站点:{} 域名:{} IP:{} 漏洞:{}".format(
                    task_name,
                    task_type_text,
                    done_suffix,
                    task_name,
                    task_type_text,
                    int(stat.get("site_cnt", 0) or 0),
                    int(stat.get("domain_cnt", 0) or 0),
                    int(stat.get("ip_cnt", 0) or 0),
                    int(stat.get("vuln_cnt", 0) or 0),
                )
            elif task_status_lower in ["error", "stop"]:
                msg = "任务[{}]({}) {}，最后阶段:{}，目标:{}".format(
                    task_name,
                    task_type_text,
                    status_text,
                    stage_text,
                    target_preview,
                )
            elif task_status_lower == "waiting":
                msg = "任务[{}]({}) 等待调度，目标:{}".format(task_name, task_type_text, target_preview)
            else:
                msg = "任务[{}]({}) 扫描中，当前阶段:{}，目标:{}".format(
                    task_name,
                    task_type_text,
                    stage_text,
                    target_preview,
                )

            records.append({
                "_seq": seq,
                "_ts": ts_value,
                "time": display_time,
                "level": level,
                "source": "SCAN",
                "msg": msg,
            })
            seq += 1

            service_items = task.get("service", [])
            if isinstance(service_items, list) and service_items:
                for service_item in service_items[-2:]:
                    service_name = _human_task_stage(service_item.get("name"))
                    elapsed = _safe_float(service_item.get("elapsed", 0), 0.0)
                    detail = _truncate_text(service_item.get("detail", ""), max_len=120)
                    if elapsed > 0:
                        msg = "任务[{}] 阶段完成: {} (耗时 {:.2f}s)".format(task_name, service_name, elapsed)
                    else:
                        msg = "任务[{}] 阶段完成: {}".format(task_name, service_name)
                    if detail:
                        msg = "{}，{}".format(msg, detail)
                    records.append({
                        "_seq": seq,
                        "_ts": ts_value,
                        "time": display_time,
                        "level": "INFO",
                        "source": "STEP",
                        "msg": msg,
                    })
                    seq += 1
    except Exception as e:
        logger.debug("build recent scan logs failed: %s", e)

    if not records:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        return [{
            "time": now,
            "level": "INFO",
            "source": "SCAN",
            "msg": "暂无扫描日志，创建任务后会在此实时展示扫描阶段",
        }]

    records.sort(key=lambda item: (item.get("_ts", 0), item.get("_seq", 0)), reverse=True)
    return [{
        "time": item.get("time", ""),
        "level": item.get("level", "INFO"),
        "source": item.get("source", "SCAN"),
        "msg": item.get("msg", ""),
    } for item in records[:safe_limit]]


def _tail_text_file_lines(file_path, max_lines):
    """
    读取文本文件末尾若干行（忽略空行）。
    """
    safe_lines = max(1, int(max_lines or 1))
    if not file_path or not os.path.isfile(file_path):
        return []

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as file_obj:
            return [line.rstrip("\r\n") for line in deque(file_obj, maxlen=safe_lines) if line.strip()]
    except Exception as e:
        logger.debug("tail worker log failed(path=%s): %s", file_path, e)
        return []


def _parse_worker_log_line(line):
    """
    解析 worker 日志行，提取时间和级别，统一为仪表盘日志结构。
    """
    raw_line = str(line or "").strip()
    if not raw_line:
        return None

    level = "INFO"
    level_match = WORKER_LOG_LEVEL_RE.search(raw_line)
    if level_match:
        level_text = str(level_match.group(1) or "").upper()
        if level_text == "WARNING":
            level_text = "WARN"
        if level_text == "CRITICAL":
            level_text = "CRIT"
        level = level_text or "INFO"

    display_time = ""
    time_match = WORKER_LOG_TIME_RE.search(raw_line)
    if time_match:
        time_text = str(time_match.group("time") or "").replace(",", ".").strip()
        display_time, _ = _parse_time_value(time_text)

    return {
        "time": display_time,
        "level": level,
        "source": "WORKER",
        "msg": raw_line,
    }


def _build_recent_worker_file_logs(limit=DEFAULT_RECENT_LOG_LIMIT):
    """
    从 arl_worker.log 构建最近扫描日志，优先展示最新日志。
    """
    safe_limit = max(1, min(int(limit or DEFAULT_RECENT_LOG_LIMIT), MAX_RECENT_LOG_LIMIT))

    candidate_paths = []
    if RECENT_SCAN_LOG_PATH:
        candidate_paths.append(RECENT_SCAN_LOG_PATH)
    if RECENT_SCAN_LOG_PATH_FALLBACK and RECENT_SCAN_LOG_PATH_FALLBACK not in candidate_paths:
        candidate_paths.append(RECENT_SCAN_LOG_PATH_FALLBACK)

    for file_path in candidate_paths:
        lines = _tail_text_file_lines(file_path, safe_limit * 4)
        if not lines:
            continue

        parsed_items = []
        for line in reversed(lines):
            parsed = _parse_worker_log_line(line)
            if not parsed:
                continue
            parsed_items.append(parsed)
            if len(parsed_items) >= safe_limit:
                break

        if parsed_items:
            return parsed_items

    return []


def _build_recent_logs(limit=DEFAULT_RECENT_LOG_LIMIT):
    """
    构建实时扫描日志（优先读取 arl_worker.log，缺失时回退任务摘要）。
    """
    worker_logs = [] if resource_access_filter("task") else _build_recent_worker_file_logs(limit=limit)
    if worker_logs:
        return worker_logs
    return _build_recent_task_summary_logs(limit=limit)


def _build_engine_status(device_info, running_tasks: int, waiting_tasks: int):
    """
    构建单机引擎状态摘要
    """
    cpu_percent = _safe_float((device_info.get("cpu") or {}).get("percent", 0), 0.0)
    memory_info = device_info.get("memory") or device_info.get("virtual_memory") or {}
    disk_info = device_info.get("disk") or device_info.get("disk_usage") or {}
    memory_percent = _safe_float(memory_info.get("percent", 0), 0.0)
    disk_percent = _safe_float(disk_info.get("percent", 0), 0.0)

    # 资源评分仅用于趋势观察，不代表精确容量评估
    resource_score = max(
        0.0,
        min(100.0, 100.0 - (cpu_percent * 0.35 + memory_percent * 0.35 + disk_percent * 0.30))
    )

    return {
        "version": "ARL Engine",
        "deploy_mode": "single",
        "deploy_mode_text": "单机部署",
        "pending_tasks": int(waiting_tasks),
        "running_tasks": int(running_tasks),
        "resource_score": round(resource_score, 1),
        "resource_score_desc": "估算值，仅供参考",
        # 兼容旧前端字段
        "cluster_online": 1,
        "cluster_total": 1,
        "queue_pending": int(waiting_tasks),
        "health_score": round(resource_score, 1),
    }


def _collect_system_monitor_snapshot():
    """
    采集系统监控实时快照，并维护历史趋势缓存。
    """
    # 延迟导入避免控制台路由加载阶段触发重型 service 包初始化。
    from app.services.system_monitor_processes import (
        aggregate_process_counts,
        collect_process_count,
        get_expected_instances,
        get_monitor_instance,
        write_process_snapshot,
    )

    device_info = utils.device_info()
    cpu_info = device_info.get("cpu", {})
    memory_info = device_info.get("memory") or device_info.get("virtual_memory") or {}
    disk_info = device_info.get("disk") or device_info.get("disk_usage") or {}

    cpu_percent = _safe_float(cpu_info.get("percent", 0), 0.0)
    memory_percent = _safe_float(memory_info.get("percent", 0), 0.0)
    disk_percent = _safe_float(disk_info.get("percent", 0), 0.0)

    net_io = psutil.net_io_counters()
    now_ts = time.time()
    now_label = datetime.now().strftime("%H:%M")

    with SYSTEM_MONITOR_LOCK:
        last_ts = _safe_float(LAST_NET_IO_SAMPLE.get("timestamp", 0), 0.0)
        last_sent = int(LAST_NET_IO_SAMPLE.get("bytes_sent", 0) or 0)
        last_recv = int(LAST_NET_IO_SAMPLE.get("bytes_recv", 0) or 0)

        interval = max(0.0, now_ts - last_ts)
        sent_delta = max(0, int(net_io.bytes_sent) - last_sent)
        recv_delta = max(0, int(net_io.bytes_recv) - last_recv)

        if interval > 0:
            net_out_bps = sent_delta / interval
            net_in_bps = recv_delta / interval
        else:
            net_out_bps = 0.0
            net_in_bps = 0.0

        LAST_NET_IO_SAMPLE["timestamp"] = now_ts
        LAST_NET_IO_SAMPLE["bytes_sent"] = int(net_io.bytes_sent)
        LAST_NET_IO_SAMPLE["bytes_recv"] = int(net_io.bytes_recv)

        sample = {
            "time": now_label,
            "cpu": round(cpu_percent, 2),
            "ram": round(memory_percent, 2),
            "disk": round(disk_percent, 2),
            "net_in": round(net_in_bps / 1024.0, 2),      # KB/s
            "net_out": round(net_out_bps / 1024.0, 2),    # KB/s
            "net": round((net_in_bps + net_out_bps) / 1024.0, 2),
        }
        SYSTEM_MONITOR_HISTORY.append(sample)

        history = list(SYSTEM_MONITOR_HISTORY)
        if not history:
            history = [sample]

        # 对历史点位降采样，前端最多展示 24 个点，避免图表拥挤
        step = max(1, len(history) // 24)
        history_24h = history[::step][-24:]

    boot_time = "-"
    try:
        boot_time = datetime.fromtimestamp(psutil.boot_time()).strftime("%Y-%m-%d %H:%M:%S")
    except Exception as e:
        logger.debug("parse boot time failed: %s", e)

    # web 请求本身作为 web 容器心跳，worker/scheduler 由独立 reporter 上报。
    # 共享心跳比挂载 Docker socket 更小权限，也能覆盖扫描工具子进程。
    write_process_snapshot(
        process_count=collect_process_count(),
        instance=get_monitor_instance(),
        updated_at=now_ts,
    )
    process_count, process_count_by_container = aggregate_process_counts()
    if not process_count_by_container:
        # 共享卷不可用时保留旧接口的单容器降级结果，避免监控接口整体失效。
        process_count = collect_process_count()

    resource = {
        "cpu_percent": round(cpu_percent, 2),
        "cpu_count": int(cpu_info.get("count", 0) or 0),
        "memory_percent": round(memory_percent, 2),
        "memory_used": memory_info.get("used", "-"),
        "memory_total": memory_info.get("total", "-"),
        "disk_percent": round(disk_percent, 2),
        "disk_used": disk_info.get("used", "-"),
        "disk_total": disk_info.get("total", "-"),
        "network_total_sent": human_size(net_io.bytes_sent),
        "network_total_recv": human_size(net_io.bytes_recv),
        "network_rate_in_kbps": round(history_24h[-1]["net_in"], 2),
        "network_rate_out_kbps": round(history_24h[-1]["net_out"], 2),
        "network_rate_total_kbps": round(history_24h[-1]["net"], 2),
        "process_count": process_count,
        "process_count_scope": "arl_app_containers",
        "process_count_expected_containers": len(get_expected_instances()),
        "process_count_online_containers": len(process_count_by_container),
        "process_count_by_container": process_count_by_container,
        "boot_time": boot_time,
    }
    return resource, history_24h


@ns.route('/info')
class ARLConsole(ARLResource):
    """系统信息查询接口"""

    @auth
    def get(self):
        """
        获取系统控制台信息
        """
        data = {
            "device_info": utils.device_info()   # 包含 CPU 内存和磁盘信息
        }
        return utils.build_ret(ErrorMsg.Success, data)


@ns.route('/dashboard')
class ARLConsoleDashboard(ARLResource):
    """仪表盘聚合数据接口"""

    @auth
    def get(self):
        """
        获取仪表盘聚合数据

        返回：
            - stats: 核心统计数据
            - device_info: 主机资源信息
            - risk_distribution: 风险分布
            - asset_trend_7d: 最近 7 天趋势
            - network_trend: 最近 6 小时流量趋势
            - recent_logs: 最近扫描日志
            - engine: 引擎状态
        """
        device_info = utils.device_info()
        # 活跃任务口径：所有非终态任务
        active_tasks = _count_active_tasks()
        # 纯运行态口径：仅 status=running（用于兼容观察）
        running_state_tasks = _count_documents("task", {"status": "running"})
        waiting_tasks = _count_documents("task", {"status": "waiting"})
        task_schedule_counts = _build_task_schedule_dashboard_counts()
        asset_monitor_scheduler_total = _count_documents("scheduler")

        today_start = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
        asset_site_total_raw = _count_documents("asset_site")
        task_site_total = _count_documents("site")

        # 优先使用资产组口径；若资产组为空则回退到任务站点口径，避免仪表盘长期显示 0。
        asset_data_source = "asset_site" if asset_site_total_raw > 0 else "site"
        asset_site_total = asset_site_total_raw if asset_site_total_raw > 0 else task_site_total
        new_assets_today = _count_daily_records(
            asset_data_source,
            today_start,
            today_start + timedelta(days=1),
            today_start.strftime("%Y-%m-%d"),
            primary_field="save_date",
        )

        stats = {
            "task_total": _count_documents("task"),
            "active_tasks": active_tasks,
            "running_tasks": active_tasks,  # 兼容旧前端字段（活跃任务）
            "running_state_tasks": running_state_tasks,
            "waiting_tasks": waiting_tasks,
            "scheduler_total": task_schedule_counts["total"],  # 兼容旧前端字段（计划任务）
            "asset_monitor_scheduler_total": asset_monitor_scheduler_total,
            "task_schedule_total": task_schedule_counts["total"],
            "task_schedule_recurrent_total": task_schedule_counts["recurrent_total"],
            "task_schedule_future_pending_total": task_schedule_counts["future_pending_total"],
            "asset_scope_total": _count_documents("asset_scope"),
            "asset_site_total": asset_site_total,
            "asset_site_total_raw": asset_site_total_raw,
            "task_site_total": task_site_total,
            "asset_data_source": asset_data_source,
            "domain_total": _count_documents("domain"),
            "ip_total": _count_documents("ip"),
            "service_total": count_service_records(),
            "url_total": _count_documents("url"),
            "vuln_total": _count_documents("vuln"),
            "github_task_total": _count_documents("github_task"),
            "new_assets_today": new_assets_today,
        }

        data = {
            "stats": stats,
            "device_info": device_info,
            "risk_distribution": _build_risk_distribution(),
            "asset_trend_7d": _build_asset_trend_7d(asset_collection=asset_data_source),
            "network_trend": _build_network_trend_6h(),
            "recent_logs": _build_recent_logs(limit=DEFAULT_RECENT_LOG_LIMIT),
            "engine": _build_engine_status(device_info, active_tasks, waiting_tasks),
            "last_updated": str(datetime.now())
        }
        return utils.build_ret(ErrorMsg.Success, data)


@ns.route('/queue_metrics')
class ARLConsoleQueueMetrics(ARLResource):
    """Celery 与 RabbitMQ 各任务队列的实时积压指标。"""

    @auth
    def get(self):
        return utils.build_ret(ErrorMsg.Success, _build_task_queue_metrics())


@ns.route('/recent_logs')
class ARLConsoleRecentLogs(ARLResource):
    """仪表盘实时扫描日志接口"""

    @auth
    def get(self):
        """
        获取最近扫描日志
        Query:
            - limit: 条数，默认 80，最大 300
        """
        limit = request.args.get("limit", DEFAULT_RECENT_LOG_LIMIT, type=int)
        logs = _build_recent_logs(limit=limit)
        data = {
            "recent_logs": logs,
            "last_updated": str(datetime.now())
        }
        return utils.build_ret(ErrorMsg.Success, data)


@ns.route('/system_monitor/')
class ARLConsoleSystemMonitor(ARLResource):
    """
    系统监控接口
    """

    @auth
    def get(self):
        """
        获取系统监控实时数据与历史趋势
        """
        try:
            resource, history_24h = _collect_system_monitor_snapshot()
            data = {
                "resource": resource,
                "history_24h": history_24h,
                "updated_at": str(datetime.now()),
            }
            return utils.build_ret(ErrorMsg.Success, data)
        except Exception as e:
            logger.exception("load system monitor failed: %s", e)
            return utils.build_ret(
                ErrorMsg.Error,
                {
                    "error": utils.safe_error_text(e),
                },
            )
