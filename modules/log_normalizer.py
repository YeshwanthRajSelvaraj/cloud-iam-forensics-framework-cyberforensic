import pandas as pd
from datetime import datetime
from config import PROCESSED_LOGS_DIR
import os

def normalize_logs(df):
    if df.empty:
        return df

    # Parse timestamps first. Invalid timestamps become NaT.
    # (We must not fill NaT with strings globally because timestamp is datetime-typed.)
    df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce', utc=True)
    df['hour'] = df['timestamp'].dt.hour
    df['day_of_week'] = df['timestamp'].dt.dayofweek

    # Fill missing values only for text/object columns.
    # Leaving numeric columns (like `hour`) as NaN allows downstream models to handle them.
    obj_cols = df.select_dtypes(include=['object']).columns
    df[obj_cols] = df[obj_cols].fillna('N/A')
    
    normalized_path = os.path.join(PROCESSED_LOGS_DIR, 'normalized_logs.csv')
    df.to_csv(normalized_path, index=False)
    return df
