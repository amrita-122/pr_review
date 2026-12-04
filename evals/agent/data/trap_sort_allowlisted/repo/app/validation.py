ALLOWED_SORT = {"name", "price", "created_at"}


def sort_column(value):
    """Only a known column name ever leaves this function."""
    return value if value in ALLOWED_SORT else "name"
