"""Generic job management for long-running background tasks."""

import threading

from frigate.jobs.job import Job
from frigate.types import JobStatusTypesEnum

# Global state and locks for enforcing single concurrent job per job type
_job_locks_guard = threading.Lock()
_job_locks: dict[str, threading.Lock] = {}
_current_jobs: dict[str, Job | None] = {}
# Keep completed jobs for retrieval, keyed by (job_type, job_id)
_completed_jobs: dict[tuple[str, str], Job] = {}
_MAX_COMPLETED_JOBS = 100


def _get_lock(job_type: str) -> threading.Lock:
    """Get or create a lock for the specified job type."""
    with _job_locks_guard:
        if job_type not in _job_locks:
            _job_locks[job_type] = threading.Lock()
        return _job_locks[job_type]


def _archive_completed_locked(old_job: Job | None) -> None:
    if old_job and old_job.status in (
        JobStatusTypesEnum.success,
        JobStatusTypesEnum.failed,
        JobStatusTypesEnum.cancelled,
    ):
        _completed_jobs[(old_job.job_type, old_job.id)] = old_job
        while len(_completed_jobs) > _MAX_COMPLETED_JOBS:
            oldest = next(iter(_completed_jobs))
            del _completed_jobs[oldest]


def set_current_job(job: Job) -> None:
    """Set the current job for a given job type."""
    lock = _get_lock(job.job_type)
    with lock:
        _archive_completed_locked(_current_jobs.get(job.job_type))
        _current_jobs[job.job_type] = job


def try_start_job(job: Job) -> Job | None:
    """Atomically register ``job`` if none is queued/running; return existing job on conflict."""
    lock = _get_lock(job.job_type)
    with lock:
        current = _current_jobs.get(job.job_type)
        if current is not None and current.status in ("queued", "running"):
            return current
        _archive_completed_locked(current)
        _current_jobs[job.job_type] = job
        return None


def clear_current_job(job_type: str, job_id: str | None = None) -> None:
    """Clear the current job for a given job type, optionally checking the ID."""
    lock = _get_lock(job_type)
    with lock:
        if job_type in _current_jobs:
            current = _current_jobs[job_type]
            if current is None or (job_id is None or current.id == job_id):
                _current_jobs[job_type] = None


def get_current_job(job_type: str) -> Job | None:
    """Get the current running/queued job for a given job type, if any."""
    lock = _get_lock(job_type)
    with lock:
        return _current_jobs.get(job_type)


def get_job_by_id(job_type: str, job_id: str) -> Job | None:
    """Get job by ID. Checks current job first, then completed jobs."""
    lock = _get_lock(job_type)
    with lock:
        # Check if it's the current job
        current = _current_jobs.get(job_type)
        if current and current.id == job_id:
            return current
        # Check if it's a completed job
        return _completed_jobs.get((job_type, job_id))


def job_is_running(job_type: str) -> bool:
    """Check if a job of the given type is currently running or queued."""
    job = get_current_job(job_type)
    return job is not None and job.status in ("queued", "running")
