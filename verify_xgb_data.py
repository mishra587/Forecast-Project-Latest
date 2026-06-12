import os
import django

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
django.setup()

from power.models.state import State
from power.models import TrainingHistory
from power.ml.trainy.train_state_load_model import *
import logging
from dateutil.relativedelta import relativedelta
from django.utils import timezone
import pandas as pd
from power.utils.timeblocks import get_state_block_minutes, interval_to_pandas_freq
from power.services.historical_data import get_state_load_data_for_range
from core.utils.helper import to_ist_naive
from power.utils.weather import get_weather_for_training
from power.ml.trainy.common import interpolate_weather_to_interval, clean_outliers, optimize_memory
from power.ml.features import add_all_features

# For UP, DL, UK
states = ['UP', 'DL', 'UK']
for code in states:
    state = State.get_by_code(code)
    print(f"\n--- State: {code} ---")
    if not state:
        print("State not found")
        continue
    
    # 1. raw rows
    block_minutes = get_state_block_minutes(state)
    end_date = timezone.now()
    start_date = end_date - relativedelta(years=5)
    
    raw_load = get_state_load_data_for_range(
        state=state,
        start_date=start_date.date(),
        end_date=end_date.date(),
        interval_minutes=block_minutes,
        fill_missing=False,
    )
    print(f"Raw load rows: {len(raw_load) if raw_load is not None else 0}")
    
    if raw_load is None or raw_load.empty:
        continue
        
    raw_load["datetime"] = pd.to_datetime(raw_load["datetime"])
    raw_load = raw_load.sort_values("datetime").reset_index(drop=True)
    raw_load["y"] = raw_load["load_mw"]
    
    # Resampling
    load_df = (
        raw_load.set_index("datetime")[["y"]]
        .resample(interval_to_pandas_freq(block_minutes))
        .mean()
        .interpolate(method="time")
        .reset_index()
        .rename(columns={"datetime": "ds"})
    )
    print(f"After resample rows: {len(load_df)}")
    
    load_df["ds"] = to_ist_naive(pd.to_datetime(load_df["ds"]))
    weather_df = get_weather_for_training(state, load_df)
    
    if weather_df is not None and not weather_df.empty:
        weather_df = interpolate_weather_to_interval(weather_df, interval_minutes=block_minutes)
        weather_df["ds"] = to_ist_naive(pd.to_datetime(weather_df["ds"]))
        training_df = pd.merge(load_df, weather_df, on="ds", how="left")
    else:
        training_df = load_df.copy()
        
    print(f"After weather join rows: {len(training_df)}")
    
    historical_feature_df = raw_load[["datetime", "y"]].rename(columns={"datetime": "ds"})
    historical_feature_df["ds"] = to_ist_naive(pd.to_datetime(historical_feature_df["ds"]))
    
    try:
        training_df = add_all_features(
            training_df,
            state,
            historical_feature_df,
            interval_minutes=block_minutes,
        )
        print(f"After feature addition rows: {len(training_df)}")
        
        training_df = clean_outliers(training_df, block_minutes=block_minutes)
        print(f"After clean outliers rows: {len(training_df)}")
        
        training_df = training_df.dropna(subset=["y"]).reset_index(drop=True)
        print(f"Final training_df (after dropna y): {len(training_df)}")
    except Exception as e:
        print(f"Exception during feature eng / cleaning: {e}")
    
    # check TrainingHistory
    xgb_history = TrainingHistory.objects.filter(state=state, model_algorithm='xgboost').count()
    prophet_history = TrainingHistory.objects.filter(state=state, model_algorithm='prophet').count()
    print(f"TrainingHistory counts -> XGBoost: {xgb_history}, Prophet: {prophet_history}")
