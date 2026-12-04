import logging

logger = logging.getLogger(__name__)


def sync(batch):
    logger.info("sync started", extra={"rows": len(batch)})
    for row in batch:
        store(row)
    logger.info("sync finished")


def store(row):
    pass
