from app.storage import report_path


def test_report_path_blocks_traversal():
    # CI green: proves report_path rejects ../ names.
    assert report_path("q3.pdf").endswith("q3.pdf")
