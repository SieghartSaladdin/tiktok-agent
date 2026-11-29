"""Runtime configuration and logger initialization for TikTok Uploader."""

import logging
from os.path import abspath, dirname, join

from tiktok_uploader.settings import load_config

config_dir = abspath(dirname(__file__))
config = load_config(join(config_dir, "config.toml"))

logger = logging.getLogger("tiktok_uploader")
logger.setLevel(logging.DEBUG)

if not logger.handlers:
    _formatter = logging.Formatter("%(asctime)s %(message)s", datefmt="[%H:%M:%S]")
    _stream_handler = logging.StreamHandler()
    _stream_handler.setLevel(logging.DEBUG)
    _stream_handler.setFormatter(_formatter)
    logger.addHandler(_stream_handler)
