"""Versioned machine-output schemas shipped with MoppScan."""

from importlib.resources import files


def report_schema_path():
    """Return the installed JSON report v1 schema resource."""
    return files(__package__).joinpath("report-v1.schema.json")
