"""
TikTok Uploader Initialization
"""

from tiktok_uploader.runtime import config, logger
from tiktok_uploader.upload import TikTokUploader, upload_video, upload_videos

__all__ = ["TikTokUploader", "config", "logger", "upload_video", "upload_videos"]
