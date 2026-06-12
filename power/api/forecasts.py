from datetime import date, timedelta
from typing import List, Optional

import pandas as pd
from django.utils import timezone
from ninja import File, Query, Router
from ninja.errors import HttpError
from ninja.files import UploadedFile

from power.api.schemas.forecasts import (
    ActualLoadPointOut,
    ActualLoadTimelineOut,
    ForecastDateQuery,
    ForecastDateRangeQuery,
    ForecastRangeOut,
    ForecastTimelineOut,
    SavedForecastListOut,
    SavedForecastQuery,
    PaginationQuery,
    UploadHistoricalLoadResponse,
)
from power.services.historical_data import get_actual_load_data_for_date
from power.services.state import get_state, get_states
from core.schemas.base import API_ERROR_CODES, ErrorResponse
from power.utils.forecast import (
    build_historical_forecast_list_response,
    build_long_horizon_forecast_response,
    build_short_horizon_forecast_response,
    build_term_ahead_forecast_response,
)
from power.utils.upload import save_power_data_from_xlsx
from core.utils.helper import make_ist
from core.utils.logger import get_logger
from accounts.permissions import admin_required, access_valid_required, state_access_required

router = Router(tags=["Forecasting"])
logger = get_logger(__name__)
ERROR_RESPONSES = {API_ERROR_CODES: ErrorResponse, 500: ErrorResponse}


@router.post(
    "/upload/loads",
    response={200: UploadHistoricalLoadResponse, **ERROR_RESPONSES},
    summary="Upload Historical Load Data (XLSX)",
    description="Allows admins to upload historical actual load data from an Excel file. The file should contain timestamps and load values (MW).",
)
@admin_required
def upload_historical_load_file(request, file: UploadedFile = File(..., description="The Excel file (.xlsx) containing historical load data.")):
    logger.info("Received file upload: %s", file.name)
    try:
        rows_inserted = save_power_data_from_xlsx(file, uploaded_by=request.auth)
        logger.info("File upload complete. Inserted %s rows.", rows_inserted)
    except ValueError as exc:
        logger.warning("File upload failed (validation error): %s", exc)
        raise HttpError(status_code=400, message=str(exc))
    except Exception as exc:
        logger.error("File upload failed (unexpected error): %s", exc, exc_info=True)
        raise HttpError(status_code=500, message=f"Error processing file: {exc}")

    return {
        "status": "success",
        "rows_inserted": rows_inserted,
    }


@router.get(
    "/term-ahead", 
    response={200: ForecastTimelineOut, **ERROR_RESPONSES},
    summary="Get Single Day Term-Ahead Forecast",
    description="""
    Generates a granular load forecast for a specific single day. 
    - **Logic**: Uses the XGBoost model.
    - **Range**: Can forecast up to 14 days in the future.
    - **Default**: Forecasts for tomorrow if no date is provided.
    """
)
@access_valid_required
@state_access_required()
def get_term_ahead_forecast(
    request, 
    state_code: str = Query(..., description="ISO code of the state (e.g., DL, MH)."), 
    query: ForecastDateQuery = Query(...)
):
    state = get_state(state_code=state_code)

    if not state:
        raise HttpError(status_code=400, message=f"State not found with state code {state_code}.")

    if query and query.forecast_date:
        forecast_date = query.forecast_date
    else:
        forecast_date = timezone.now().date() + timedelta(days=1)

    max_date = timezone.now().date() + timedelta(days=14)
    if forecast_date > max_date:
        raise HttpError(status_code=400, message="Forecast date cannot be more than 14 days in the future.")

    return build_term_ahead_forecast_response(state=state, forecast_date=forecast_date)


@router.get(
    "/short-term",
    response={200: ForecastRangeOut, **ERROR_RESPONSES},
    summary="Get Short-Term Load Forecast",
    description="""
    Generates a daily-summarized forecast for a short period (up to 14 days).
    - **Logic**: Uses the XGBoost model.
    - **Parameters**: Optional `from_date` and `to_date` query parameters (ISO format). If omitted, defaults to today as `from_date` and a 7‑day range.
    - **Validation**: The date range must not exceed 14 days.
    - **Pagination**: Supports paginated daily summaries.
    """
)
@access_valid_required
@state_access_required()
def get_short_term_forecast(
    request,
    state_code: str = Query(..., description="ISO code of the state."),
    date_range: ForecastDateRangeQuery = Query(ForecastDateRangeQuery()),
    pagination: PaginationQuery = Query(...),
):
    state = get_state(state_code=state_code)

    if not state:
        raise HttpError(status_code=400, message=f"State not found with state code {state_code}.")

    from_date = date_range.from_date or timezone.now().date()
    to_date = date_range.to_date or (from_date + timedelta(days=6))  # default 7‑day range

    # Validate range does not exceed 14 days
    if (to_date - from_date).days + 1 > 14:
        raise HttpError(
            status_code=400,
            message="Weather forecast data is available for a maximum of 14 days only."
        )

    return build_short_horizon_forecast_response(
        state=state,
        from_date=from_date,
        to_date=to_date,
        page=pagination.page,
        page_size=pagination.page_size,
    )


# @router.get(
#     "/long-term", 
#     response={200: ForecastRangeOut, **ERROR_RESPONSES},
#     summary="Get Long-Term Load Forecast",
#     description="""
#     Generates a daily-summarized forecast for a long period (e.g., 30 or 90 days).
#     - **Logic**: Uses the Facebook Prophet model, which is better for capturing seasonality.
#     - **Pagination**: Supports paginated daily summaries.
#     - **Default**: 30-day range starting from today.
#     """
# )
# @access_valid_required
# @state_access_required()
# def get_long_term_forecast(
#     request, 
#     state_code: str = Query(..., description="ISO code of the state."), 
#     days: int = Query(30, description="Number of days to forecast from today."), 
#     query: PaginationQuery = Query(...)
# ):
#     state = get_state(state_code=state_code)

#     if not state:
#         raise HttpError(status_code=400, message=f"State not found with state code {state_code}.")

#     from_date = timezone.now().date()
#     to_date = from_date + timedelta(days=days - 1)
#     return build_long_horizon_forecast_response(
#         state=state, from_date=from_date, to_date=to_date, page=query.page, page_size=query.page_size
#     )


# @router.get(
#     "/custom-range",
#     response={200: ForecastRangeOut, **ERROR_RESPONSES},
#     summary="Get Custom Range Forecast",
#     description="""
#     Generates a load forecast for a user-specified date range.
#     - **Logic**: Uses the Prophet model.
#     - **Input**: Requires start and end dates.
#     - **Pagination**: Supports pagination of the daily results.
#     """
# )
# @access_valid_required
# @state_access_required()
# def get_custom_range_forecast(
#     request, 
#     state_code: str = Query(..., description="ISO code of the state."), 
#     query: ForecastDateRangeQuery = Query(...), 
#     pagination: PaginationQuery = Query(...)
# ):
#     state = get_state(state_code=state_code)

#     if not state:
#         raise HttpError(status_code=400, message=f"State not found with state code {state_code}.")

#     from_date = query.from_date or timezone.now().date()
#     to_date = query.to_date or from_date
#     return build_long_horizon_forecast_response(
#         state=state, from_date=from_date, to_date=to_date, page=pagination.page, page_size=pagination.page_size
#     )


@router.get(
    "/history", 
    response={200: SavedForecastListOut, **ERROR_RESPONSES},
    summary="List Saved Prediction History",
    description="""
    Fetches previously saved (archived) forecasts from the database history.
    - **Filter**: Can search by a specific forecast date or a range.
    - **Actual Data**: If available, the response includes calculated MAPE for the historical forecast.
    """
)
@access_valid_required
@state_access_required()
def list_saved_forecasts(
    request,
    state_code: str = Query(..., description="ISO code of the state."),
    query: SavedForecastQuery = Query(...),
):
    state = get_state(state_code=state_code)

    if not state:
        raise HttpError(status_code=400, message=f"State not found with state code {state_code}")

    return build_historical_forecast_list_response(
        state=state,
        forecast_date=query.forecast_date,
        from_date=query.from_date,
        to_date=query.to_date,
        page=query.page,
        page_size=query.page_size,
    )


@router.get(
    "/actual-loads", 
    response={200: ActualLoadTimelineOut, **ERROR_RESPONSES},
    summary="Get Actual Load Points",
    description="Fetches real-time actual load data for a specific date from the database."
)
@access_valid_required
@state_access_required()
def get_actual_load_points(
    request, 
    state_code: str = Query(..., description="ISO code of the state."), 
    dt_date: Optional[date] = Query(None, description="The date to fetch actual loads for (YYYY-MM-DD). Default is today.")
):
    state = get_state(state_code=state_code)

    if not state:
        raise HttpError(status_code=404, message=f"State not found: {state_code}")

    target_date = dt_date or timezone.now().date()
    from power.utils.forecast import build_actual_load_response
    return build_actual_load_response(state=state, target_date=target_date)
