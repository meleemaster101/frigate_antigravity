from typing import Annotated

from pydantic import BaseModel, Field
from pydantic.json_schema import SkipJsonSchema

from frigate.review.types import SeverityEnum


class ReviewQueryParams(BaseModel):
    cameras: str = "all"
    labels: str = "all"
    zones: str = "all"
    reviewed: int | SkipJsonSchema[None] = None
    limit: Annotated[int, Field(ge=1, le=5000)] | SkipJsonSchema[None] = None
    severity: SeverityEnum | SkipJsonSchema[None] = None
    before: Annotated[float, Field(allow_inf_nan=False)] | SkipJsonSchema[None] = None
    after: Annotated[float, Field(allow_inf_nan=False)] | SkipJsonSchema[None] = None
    sort: str | SkipJsonSchema[None] = None


class ReviewSummaryQueryParams(BaseModel):
    cameras: str = "all"
    labels: str = "all"
    zones: str = "all"
    timezone: str = "UTC"


class ReviewActivityMotionQueryParams(BaseModel):
    cameras: str = "all"
    before: Annotated[float, Field(allow_inf_nan=False)] | SkipJsonSchema[None] = None
    after: Annotated[float, Field(allow_inf_nan=False)] | SkipJsonSchema[None] = None
    scale: int = Field(default=30, ge=1, le=3600)
