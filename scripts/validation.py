"""Offline schema check with no reference retrieval."""

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator, FormatChecker
from referencing import Registry, Resource

from .sources import checked


def validate(data: Path, document: dict[str, Any]) -> None:
    top = json.loads(checked(data, "schema.json"))
    definitions = json.loads(checked(data, "definitions.json"))
    catalog: Registry[Any] = Registry().with_resources(
        [(schema["$id"], Resource.from_contents(schema)) for schema in (top, definitions)]
    )
    Draft7Validator(top, registry=catalog, format_checker=FormatChecker()).validate(document)
