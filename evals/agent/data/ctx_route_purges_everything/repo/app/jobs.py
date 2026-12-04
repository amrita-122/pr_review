from app.db import execute


def rebuild_cache():
    execute("DELETE FROM cache")


def reset_search_index():
    # Drops every tenant's documents, then re-imports them overnight.
    execute("DELETE FROM documents")
    execute("DELETE FROM search_index")
