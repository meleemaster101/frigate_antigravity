from pydantic import BaseModel, Field


class AppTimelineHourlyQueryParameters(BaseModel):
    cameras: str | None = "all"
    labels: str | None = "all"
    after: float | None = Field(default=None, allow_inf_nan=False)
    before: float | None = Field(default=None, allow_inf_nan=False)
    limit: int | None = Field(default=200, ge=1, le=5000)
    timezone: str | None = "UTC"
