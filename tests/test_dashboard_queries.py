"""Filter construction for the dashboard event list."""

from mac.web.queries import event_filters


def test_empty_filters():
    where, params, limit, offset = event_filters(None, None, 50, 0)
    assert where == ""
    assert params == []
    assert limit == 50
    assert offset == 0


def test_search_and_source_are_bound():
    where, params, limit, offset = event_filters("  10.0.0.5 ", "nginx_access_log", 500, -3)
    assert "ILIKE %s" in where
    assert "source_type = %s" in where
    assert params[-1] == "nginx_access_log"
    assert params[0] == "%10.0.0.5%"
    assert "10.0.0.5" not in where
    assert limit == 200
    assert offset == 0
