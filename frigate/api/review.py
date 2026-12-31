"""Review apis."""

import asyncio
import datetime
import logging
from functools import reduce
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request
from fastapi.params import Depends
from fastapi.responses import JSONResponse
from peewee import Case, DoesNotExist, fn, operator
from playhouse.shortcuts import model_to_dict

from frigate.api.auth import (
    allow_any_authenticated,
    get_allowed_cameras_for_filter,
    get_current_user,
    require_camera_access,
    require_full_camera_access,
    require_role,
)
from frigate.api.defs.query.review_query_parameters import (
    ReviewActivityMotionQueryParams,
    ReviewQueryParams,
    ReviewSummaryQueryParams,
)
from frigate.api.defs.request.review_body import ReviewModifyMultipleBody
from frigate.api.defs.response.generic_response import GenericResponse
from frigate.api.defs.response.review_response import (
    ReviewActivityMotionResponse,
    ReviewSegmentResponse,
    ReviewSummaryResponse,
)
from frigate.api.defs.tags import Tags
from frigate.const import STREAM_TYPE_MAIN
from frigate.embeddings import EmbeddingsContext
from frigate.models import Recordings, ReviewSegment, UserReviewStatus
from frigate.review.types import SeverityEnum
from frigate.util.recording_coverage import recording_overlap
from frigate.util.time import get_dst_transitions

logger = logging.getLogger(__name__)

router = APIRouter(tags=[Tags.review])


def get_label_clause(label: str, include_audio: bool = True):
    """Build a clause matching a label within a review segment's data.

    Verified objects are stored with a `-verified` suffix (eg. `person-verified`)
    so that variant is matched as well.
    """
    clause = (ReviewSegment.data["objects"].cast("text") % f'*"{label}"*') | (
        ReviewSegment.data["objects"].cast("text") % f'*"{label}-verified"*'
    )

    if include_audio:
        clause |= ReviewSegment.data["audio"].cast("text") % f'*"{label}"*'

    return clause


@router.get(
    "/review",
    response_model=list[ReviewSegmentResponse],
    dependencies=[Depends(allow_any_authenticated())],
)
def review(
    params: ReviewQueryParams = Depends(),
    current_user: dict = Depends(get_current_user),
    allowed_cameras: list[str] = Depends(get_allowed_cameras_for_filter),
):
    if isinstance(current_user, JSONResponse):
        return current_user

    user_id = current_user["username"]

    cameras = params.cameras
    labels = params.labels
    zones = params.zones
    reviewed = params.reviewed
    limit = params.limit
    severity = params.severity
    before = (
        params.before
        if params.before is not None
        else datetime.datetime.now().timestamp()
    )

    if params.after is not None:
        after = params.after
    elif params.before is not None:
        after = 0
    else:
        after = (datetime.datetime.now() - datetime.timedelta(hours=24)).timestamp()

    clauses = [
        (ReviewSegment.start_time < before)
        & ((ReviewSegment.end_time.is_null(True)) | (ReviewSegment.end_time > after))
    ]

    if cameras != "all":
        requested = set(cameras.split(","))
        filtered = requested.intersection(allowed_cameras)
        if not filtered:
            return JSONResponse(content=[])
        camera_list = list(filtered)
    else:
        camera_list = allowed_cameras
    clauses.append(ReviewSegment.camera << camera_list)

    if labels != "all":
        # use matching so segments with multiple labels
        # still match on a search where any label matches
        label_clauses = []
        filtered_labels = labels.split(",")

        for label in filtered_labels:
            label_clauses.append(get_label_clause(label))
        clauses.append(reduce(operator.or_, label_clauses))

    if zones != "all":
        # use matching so segments with multiple zones
        # still match on a search where any zone matches
        zone_clauses = []
        filtered_zones = zones.split(",")

        for zone in filtered_zones:
            zone_clauses.append(
                ReviewSegment.data["zones"].cast("text") % f'*"{zone}"*'
            )
        clauses.append(reduce(operator.or_, zone_clauses))

    if severity:
        clauses.append(ReviewSegment.severity == severity)

    # Join with UserReviewStatus to get per-user review status
    review_query = (
        ReviewSegment.select(
            ReviewSegment.id,
            ReviewSegment.camera,
            ReviewSegment.start_time,
            ReviewSegment.end_time,
            ReviewSegment.severity,
            ReviewSegment.thumb_path,
            ReviewSegment.data,
            fn.COALESCE(UserReviewStatus.has_been_reviewed, False).alias(
                "has_been_reviewed"
            ),
        )
        .left_outer_join(
            UserReviewStatus,
            on=(
                (ReviewSegment.id == UserReviewStatus.review_segment)
                & (UserReviewStatus.user_id == user_id)
            ),
        )
        .where(reduce(operator.and_, clauses))
    )

    # Filter unreviewed items without subquery
    if reviewed == 0:
        review_query = review_query.where(
            (UserReviewStatus.has_been_reviewed == False)
            | (UserReviewStatus.has_been_reviewed.is_null())
        )
    elif reviewed == 1:
        review_query = review_query.where(UserReviewStatus.has_been_reviewed == True)

    if params.sort == "date_asc":
        order_by = ReviewSegment.start_time.asc()
    else:
        order_by = ReviewSegment.start_time.desc()

    # Apply ordering and limit
    effective_limit = min(limit, 5000) if limit is not None else 5000
    review_query = (
        review_query.order_by(order_by).limit(effective_limit).dicts().iterator()
    )

    return JSONResponse(content=[r for r in review_query])


@router.get(
    "/review_ids",
    response_model=list[ReviewSegmentResponse],
    dependencies=[Depends(allow_any_authenticated())],
)
async def review_ids(request: Request, ids: str):
    ids = ids.split(",")

    if not ids:
        return JSONResponse(
            content=({"success": False, "message": "Valid list of ids must be sent"}),
            status_code=400,
        )

    try:
        reviews = await asyncio.to_thread(
            lambda: list(
                ReviewSegment.select().where(ReviewSegment.id << ids).dicts().iterator()
            )
        )
    except Exception:
        return JSONResponse(
            content=({"success": False, "message": "Review segments not found"}),
            status_code=400,
        )

    found_ids = {r["id"] for r in reviews}
    for review_id in ids:
        if review_id not in found_ids:
            return JSONResponse(
                content=(
                    {"success": False, "message": f"Review {review_id} not found"}
                ),
                status_code=404,
            )

    for review in reviews:
        await require_camera_access(review["camera"], request=request)

    return JSONResponse(reviews)


@router.get(
    "/review/summary",
    response_model=ReviewSummaryResponse,
    dependencies=[Depends(allow_any_authenticated())],
)
def review_summary(
    params: ReviewSummaryQueryParams = Depends(),
    current_user: dict = Depends(get_current_user),
    allowed_cameras: list[str] = Depends(get_allowed_cameras_for_filter),
):
    if isinstance(current_user, JSONResponse):
        return current_user

    user_id = current_user["username"]

    day_ago = (datetime.datetime.now() - datetime.timedelta(hours=24)).timestamp()

    cameras = params.cameras
    labels = params.labels
    zones = params.zones

    clauses = [(ReviewSegment.start_time > day_ago)]

    if cameras != "all":
        requested = set(cameras.split(","))
        filtered = requested.intersection(allowed_cameras)
        if not filtered:
            return JSONResponse(content={})
        camera_list = list(filtered)
    else:
        camera_list = allowed_cameras
    clauses.append(ReviewSegment.camera << camera_list)

    if labels != "all":
        # use matching so segments with multiple labels
        # still match on a search where any label matches
        label_clauses = []
        filtered_labels = labels.split(",")

        for label in filtered_labels:
            label_clauses.append(get_label_clause(label))
        clauses.append(reduce(operator.or_, label_clauses))
    if zones != "all":
        # use matching so segments with multiple zones
        # still match on a search where any zone matches
        zone_clauses = []
        filtered_zones = zones.split(",")

        for zone in filtered_zones:
            zone_clauses.append(
                ReviewSegment.data["zones"].cast("text") % f'*"{zone}"*'
            )
        clauses.append(reduce(operator.or_, zone_clauses))

    last_24_query = (
        ReviewSegment.select(
            fn.SUM(
                Case(
                    None,
                    [
                        (
                            (ReviewSegment.severity == SeverityEnum.alert)
                            & (UserReviewStatus.has_been_reviewed == True),
                            1,
                        )
                    ],
                    0,
                )
            ).alias("reviewed_alert"),
            fn.SUM(
                Case(
                    None,
                    [
                        (
                            (ReviewSegment.severity == SeverityEnum.detection)
                            & (UserReviewStatus.has_been_reviewed == True),
                            1,
                        )
                    ],
                    0,
                )
            ).alias("reviewed_detection"),
            fn.SUM(
                Case(
                    None,
                    [
                        (
                            (ReviewSegment.severity == SeverityEnum.alert),
                            1,
                        )
                    ],
                    0,
                )
            ).alias("total_alert"),
            fn.SUM(
                Case(
                    None,
                    [
                        (
                            (ReviewSegment.severity == SeverityEnum.detection),
                            1,
                        )
                    ],
                    0,
                )
            ).alias("total_detection"),
        )
        .left_outer_join(
            UserReviewStatus,
            on=(
                (ReviewSegment.id == UserReviewStatus.review_segment)
                & (UserReviewStatus.user_id == user_id)
            ),
        )
        .where(reduce(operator.and_, clauses))
        .dicts()
        .get()
    )

    clauses = []

    if cameras != "all":
        requested = set(cameras.split(","))
        filtered = requested.intersection(allowed_cameras)
        if not filtered:
            return JSONResponse(content={})
        camera_list = list(filtered)
    else:
        camera_list = allowed_cameras
    clauses.append(ReviewSegment.camera << camera_list)

    if labels != "all":
        # use matching so segments with multiple labels
        # still match on a search where any label matches
        label_clauses = []
        filtered_labels = labels.split(",")

        for label in filtered_labels:
            label_clauses.append(get_label_clause(label, include_audio=False))

        clauses.append(reduce(operator.or_, label_clauses))

    # Find the time range of available data
    time_range_query = (
        ReviewSegment.select(
            fn.MIN(ReviewSegment.start_time).alias("min_time"),
            fn.MAX(ReviewSegment.start_time).alias("max_time"),
        )
        .where(reduce(operator.and_, clauses) if clauses else True)
        .dicts()
        .get()
    )

    min_time = time_range_query.get("min_time")
    max_time = time_range_query.get("max_time")

    data = {
        "last24Hours": last_24_query,
    }

    # If no data, return early
    if min_time is None or max_time is None:
        return JSONResponse(content=data)

    # Get DST transition periods
    dst_periods = get_dst_transitions(params.timezone, min_time, max_time)

    day_in_seconds = 60 * 60 * 24

    # Query each DST period separately with the correct offset
    for period_start, period_end, period_offset in dst_periods:
        # Calculate hour/minute modifiers for this period
        hours_offset = int(period_offset / 60 / 60)
        minutes_offset = int(period_offset / 60 - hours_offset * 60)
        period_hour_modifier = f"{hours_offset} hour"
        period_minute_modifier = f"{minutes_offset} minute"

        # Build clauses including time range for this period
        period_clauses = clauses.copy()
        period_clauses.append(
            (ReviewSegment.start_time >= period_start)
            & (ReviewSegment.start_time <= period_end)
        )

        period_query = (
            ReviewSegment.select(
                fn.strftime(
                    "%Y-%m-%d",
                    fn.datetime(
                        ReviewSegment.start_time,
                        "unixepoch",
                        period_hour_modifier,
                        period_minute_modifier,
                    ),
                ).alias("day"),
                fn.SUM(
                    Case(
                        None,
                        [
                            (
                                (ReviewSegment.severity == SeverityEnum.alert)
                                & (UserReviewStatus.has_been_reviewed == True),
                                1,
                            )
                        ],
                        0,
                    )
                ).alias("reviewed_alert"),
                fn.SUM(
                    Case(
                        None,
                        [
                            (
                                (ReviewSegment.severity == SeverityEnum.detection)
                                & (UserReviewStatus.has_been_reviewed == True),
                                1,
                            )
                        ],
                        0,
                    )
                ).alias("reviewed_detection"),
                fn.SUM(
                    Case(
                        None,
                        [
                            (
                                (ReviewSegment.severity == SeverityEnum.alert),
                                1,
                            )
                        ],
                        0,
                    )
                ).alias("total_alert"),
                fn.SUM(
                    Case(
                        None,
                        [
                            (
                                (ReviewSegment.severity == SeverityEnum.detection),
                                1,
                            )
                        ],
                        0,
                    )
                ).alias("total_detection"),
            )
            .left_outer_join(
                UserReviewStatus,
                on=(
                    (ReviewSegment.id == UserReviewStatus.review_segment)
                    & (UserReviewStatus.user_id == user_id)
                ),
            )
            .where(reduce(operator.and_, period_clauses))
            .group_by(
                (ReviewSegment.start_time + period_offset).cast("int") / day_in_seconds
            )
            .order_by(ReviewSegment.start_time.desc())
        )

        # Merge results from this period
        for e in period_query.dicts().iterator():
            day_key = e["day"]
            if day_key in data:
                # Merge counts if day already exists (edge case at DST boundary)
                data[day_key]["reviewed_alert"] += e["reviewed_alert"] or 0
                data[day_key]["reviewed_detection"] += e["reviewed_detection"] or 0
                data[day_key]["total_alert"] += e["total_alert"] or 0
                data[day_key]["total_detection"] += e["total_detection"] or 0
            else:
                data[day_key] = e

    return JSONResponse(content=data)


@router.post(
    "/reviews/viewed",
    response_model=GenericResponse,
    dependencies=[Depends(allow_any_authenticated())],
)
async def set_multiple_reviewed(
    request: Request,
    body: ReviewModifyMultipleBody,
    current_user: dict = Depends(get_current_user),
):
    if isinstance(current_user, JSONResponse):
        return current_user

    user_id = current_user["username"]

    reviews = await asyncio.to_thread(
        lambda: list(
            ReviewSegment.select(ReviewSegment.id, ReviewSegment.camera).where(
                ReviewSegment.id << body.ids
            )
        )
    )

    for review in reviews:
        await require_camera_access(review.camera, request=request)

    found_ids = [r.id for r in reviews]

    if found_ids:

        def _apply_reviewed() -> None:
            existing_statuses = list(
                UserReviewStatus.select().where(
                    (UserReviewStatus.user_id == user_id)
                    & (UserReviewStatus.review_segment << found_ids)
                )
            )

            status_by_review = {s.review_segment_id: s for s in existing_statuses}

            to_update = []
            to_create = []

            for review_id in found_ids:
                if review_id in status_by_review:
                    status = status_by_review[review_id]
                    if status.has_been_reviewed != body.reviewed:
                        status.has_been_reviewed = body.reviewed
                        to_update.append(status)
                else:
                    to_create.append(
                        {
                            "user_id": user_id,
                            "review_segment_id": review_id,
                            "has_been_reviewed": body.reviewed,
                        }
                    )

            if to_update:
                UserReviewStatus.bulk_update(
                    to_update,
                    fields=[UserReviewStatus.has_been_reviewed],
                    batch_size=100,
                )

            if to_create:
                UserReviewStatus.insert_many(to_create).on_conflict_ignore().execute()

        await asyncio.to_thread(_apply_reviewed)

    return JSONResponse(
        content=(
            {
                "success": True,
                "message": f"Marked multiple items as {'reviewed' if body.reviewed else 'unreviewed'}",
            }
        ),
        status_code=200,
    )


@router.post(
    "/reviews/delete",
    response_model=GenericResponse,
    dependencies=[Depends(require_role(["admin"]))],
)
def delete_reviews(body: ReviewModifyMultipleBody):
    list_of_ids = body.ids
    batch_size = 500
    for i in range(0, len(list_of_ids), batch_size):
        batch_ids = list_of_ids[i : i + batch_size]
        reviews = (
            ReviewSegment.select(
                ReviewSegment.camera,
                ReviewSegment.start_time,
                ReviewSegment.end_time,
            )
            .where(ReviewSegment.id << batch_ids)
            .dicts()
            .iterator()
        )
        ranges_by_camera: dict[str, list[tuple[float, float]]] = {}
        for review in reviews:
            if review["start_time"] is None or review["end_time"] is None:
                continue
            ranges_by_camera.setdefault(review["camera"], []).append(
                (review["start_time"], review["end_time"])
            )

        recording_ids_set: set[str] = set()
        for camera_name, intervals in ranges_by_camera.items():
            intervals.sort()
            merged: list[tuple[float, float]] = []
            for start_time, end_time in intervals:
                if merged and start_time <= merged[-1][1]:
                    merged[-1] = (merged[-1][0], max(merged[-1][1], end_time))
                else:
                    merged.append((start_time, end_time))

            for seg_start, seg_end in merged:
                recordings = (
                    Recordings.select(Recordings.id, Recordings.path)
                    .where(recording_overlap(seg_start, seg_end))
                    .where(Recordings.camera == camera_name)
                    .dicts()
                    .iterator()
                )

                for recording in recordings:
                    if recording["id"] in recording_ids_set:
                        continue
                    try:
                        Path(recording["path"]).unlink(missing_ok=True)
                    except OSError as e:
                        logger.error(
                            "Failed to delete recording file %s: %s",
                            recording["path"],
                            e,
                        )
                    recording_ids_set.add(recording["id"])

        recording_ids = list(recording_ids_set)
        for j in range(0, len(recording_ids), batch_size):
            Recordings.delete().where(
                Recordings.id << recording_ids[j : j + batch_size]
            ).execute()
        ReviewSegment.delete().where(ReviewSegment.id << batch_ids).execute()
        UserReviewStatus.delete().where(
            UserReviewStatus.review_segment << batch_ids
        ).execute()

    return JSONResponse(
        content=({"success": True, "message": "Deleted review items."}), status_code=200
    )


_MAX_MOTION_ACTIVITY_SPAN_S = 31 * 86400
_MAX_MOTION_ACTIVITY_BUCKETS = 50000


@router.get(
    "/review/activity/motion",
    response_model=list[ReviewActivityMotionResponse],
    dependencies=[Depends(allow_any_authenticated())],
)
def motion_activity(
    params: ReviewActivityMotionQueryParams = Depends(),
    allowed_cameras: list[str] = Depends(get_allowed_cameras_for_filter),
):
    """Get motion and audio activity."""
    cameras = params.cameras
    before = params.before or datetime.datetime.now().timestamp()
    after = (
        params.after
        or (datetime.datetime.now() - datetime.timedelta(hours=1)).timestamp()
    )
    # get scale in seconds
    scale = params.scale

    if after >= before:
        return JSONResponse(
            content={"success": False, "message": "after must be before before"},
            status_code=400,
        )
    span = before - after
    if (
        span > _MAX_MOTION_ACTIVITY_SPAN_S
        or (span / scale) > _MAX_MOTION_ACTIVITY_BUCKETS
    ):
        return JSONResponse(
            content={
                "success": False,
                "message": "Requested motion activity window is too large for the given scale",
            },
            status_code=400,
        )

    clauses = [(Recordings.start_time > after) & (Recordings.end_time < before)]
    clauses.append(Recordings.motion > 0)
    # sub rows duplicate the camera's motion stats, so only count main rows
    clauses.append(Recordings.stream_type == STREAM_TYPE_MAIN)

    if cameras != "all":
        requested = set(cameras.split(","))
        filtered = requested.intersection(allowed_cameras)
        if not filtered:
            return JSONResponse(content=[])
        camera_list = list(filtered)
    else:
        camera_list = list(allowed_cameras)

    clauses.append(Recordings.camera << camera_list)

    rows = (
        Recordings.select(
            Recordings.camera,
            Recordings.start_time,
            Recordings.motion,
        )
        .where(reduce(operator.and_, clauses))
        .order_by(Recordings.start_time.asc())
        .tuples()
        .iterator()
    )

    # Sparse bucket aggregation avoids materializing empty gap rows in pandas
    buckets: dict[int, list[Any]] = {}
    single_camera = len(camera_list) == 1
    for cam, start_time, motion_val in rows:
        bucket_ts = int(start_time // scale) * scale
        val = float(motion_val)
        entry = buckets.get(bucket_ts)
        if entry is None:
            buckets[bucket_ts] = [val, cam if single_camera else {cam}]
        else:
            if val > entry[0]:
                entry[0] = val
            if not single_camera:
                entry[1].add(cam)

    if not buckets:
        logger.warning("No motion data found for the requested time range")
        return JSONResponse(content=[])

    sorted_ts = sorted(buckets.keys())
    chunk_seconds = max(scale, int(60 * (60 / scale)) * scale)
    first_ts = sorted_ts[0]

    # Group non-empty buckets into hour-sized normalization chunks matching the
    # original resample chunking (where empty buckets contributed min=0).
    chunk_max: dict[int, float] = {}
    for ts in sorted_ts:
        chunk_idx = (ts - first_ts) // chunk_seconds
        val = buckets[ts][0]
        if val > chunk_max.get(chunk_idx, 0.0):
            chunk_max[chunk_idx] = val

    normalized = []
    for ts in sorted_ts:
        val, cam_info = buckets[ts]
        chunk_idx = (ts - first_ts) // chunk_seconds
        max_val = chunk_max[chunk_idx]
        norm_motion = (val / max_val) * 100.0 if max_val > 0 else 0.0
        cam_str = cam_info if single_camera else ",".join(cam_info)
        normalized.append(
            {
                "start_time": ts,
                "motion": norm_motion,
                "camera": cam_str,
            }
        )
    return JSONResponse(content=normalized)


@router.get(
    "/review/event/{event_id}",
    response_model=ReviewSegmentResponse,
    dependencies=[Depends(allow_any_authenticated())],
)
def get_review_from_event(
    event_id: str,
    allowed_cameras: list[str] = Depends(get_allowed_cameras_for_filter),
):
    try:
        review = ReviewSegment.get(
            (ReviewSegment.camera << allowed_cameras)
            & (
                fn.instr(ReviewSegment.data["detections"].cast("text"), f'"{event_id}"')
                > 0
            )
        )
        return JSONResponse(model_to_dict(review))
    except DoesNotExist:
        return JSONResponse(
            content={"success": False, "message": "Review item not found"},
            status_code=404,
        )


@router.get(
    "/review/{review_id}",
    response_model=ReviewSegmentResponse,
    dependencies=[Depends(allow_any_authenticated())],
)
async def get_review(request: Request, review_id: str):
    try:
        review = await asyncio.to_thread(
            ReviewSegment.get, ReviewSegment.id == review_id
        )
        await require_camera_access(review.camera, request=request)
        return JSONResponse(content=model_to_dict(review))
    except DoesNotExist:
        return JSONResponse(
            content={"success": False, "message": "Review item not found"},
            status_code=404,
        )


@router.put(
    "/review/{review_id}/regenerate_description",
    response_model=GenericResponse,
    dependencies=[Depends(require_role(["admin"]))],
    summary="Generate a review item description",
    description="""Re-runs a review item through the GenAI descriptions process.
    Frames are always taken from recordings, and both alerts and detections are
    accepted regardless of the camera's GenAI alerts/detections toggles.
    """,
)
async def regenerate_review_description(request: Request, review_id: str):
    try:
        review: ReviewSegment = await asyncio.to_thread(
            ReviewSegment.get, ReviewSegment.id == review_id
        )
    except DoesNotExist:
        return JSONResponse(
            content={
                "success": False,
                "message": "Review " + review_id + " not found",
            },
            status_code=404,
        )

    await require_camera_access(review.camera, request=request)

    if review.end_time is None:
        return JSONResponse(
            content={
                "success": False,
                "message": "Review " + review_id + " has not ended yet",
            },
            status_code=400,
        )

    camera_config = request.app.frigate_config.cameras.get(review.camera)

    if camera_config is None or not camera_config.review.genai.enabled:
        return JSONResponse(
            content={
                "success": False,
                "message": "GenAI descriptions must be enabled for this camera",
            },
            status_code=400,
        )

    if request.app.genai_manager.description_client is None:
        return JSONResponse(
            content={
                "success": False,
                "message": "A GenAI provider with the descriptions role must be configured",
            },
            status_code=400,
        )

    context: EmbeddingsContext = request.app.embeddings
    await asyncio.to_thread(context.regenerate_review_description, review_id)

    return JSONResponse(
        content={
            "success": True,
            "message": "Review "
            + review_id
            + " description generation has been requested",
        },
        status_code=202,
    )


@router.delete(
    "/review/{review_id}/viewed",
    response_model=GenericResponse,
    dependencies=[Depends(allow_any_authenticated())],
)
async def set_not_reviewed(
    request: Request,
    review_id: str,
    current_user: dict = Depends(get_current_user),
):
    if isinstance(current_user, JSONResponse):
        return current_user

    user_id = current_user["username"]

    try:
        review: ReviewSegment = await asyncio.to_thread(
            ReviewSegment.get, ReviewSegment.id == review_id
        )
    except DoesNotExist:
        return JSONResponse(
            content=(
                {"success": False, "message": "Review " + review_id + " not found"}
            ),
            status_code=404,
        )

    await require_camera_access(review.camera, request=request)

    def _delete_user_review() -> None:
        try:
            user_review = UserReviewStatus.get(
                UserReviewStatus.user_id == user_id,
                UserReviewStatus.review_segment == review,
            )
            # we could update here instead of delete if we need
            user_review.delete_instance()
        except DoesNotExist:
            pass  # Already effectively "not reviewed"

    await asyncio.to_thread(_delete_user_review)

    return JSONResponse(
        content=({"success": True, "message": f"Set Review {review_id} as not viewed"}),
        status_code=200,
    )


# Intentionally not camera scoped, as the summary correlates each flagged event
# with overlapping activity on other cameras. Restricted to callers who can
# already see every camera, so the unscoped query discloses nothing.
@router.post(
    "/review/summarize/start/{start_ts}/end/{end_ts}",
    dependencies=[Depends(require_full_camera_access)],
    description="Use GenAI to summarize review items over a period of time.",
)
def generate_review_summary(request: Request, start_ts: float, end_ts: float):
    if not request.app.genai_manager.description_client:
        return JSONResponse(
            content=(
                {
                    "success": False,
                    "message": "GenAI must be configured to use this feature.",
                }
            ),
            status_code=400,
        )

    context: EmbeddingsContext = request.app.embeddings
    summary = context.generate_review_summary(start_ts, end_ts)

    if summary:
        return JSONResponse(
            content=({"success": True, "summary": summary}), status_code=200
        )
    else:
        return JSONResponse(
            content=({"success": False, "message": "Failed to create summary."}),
            status_code=500,
        )
