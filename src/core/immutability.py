"""Small recursive immutable containers for security-relevant Pydantic models."""

from __future__ import annotations

from typing import Any, Mapping, TypeVar

from pydantic import BaseModel


ModelT = TypeVar("ModelT", bound=BaseModel)


class FrozenDict(dict):
    """A JSON-like dict that refuses mutation, including nested values."""

    def __init__(self, values: Mapping[str, Any] | None = None, /, **kwargs: Any) -> None:
        dict.__init__(self)
        for key, value in dict(values or {}, **kwargs).items():
            dict.__setitem__(self, key, freeze_json_value(value))

    def _immutable(self, *_args: Any, **_kwargs: Any) -> None:
        raise TypeError("FrozenDict is immutable")

    __setitem__ = _immutable
    __delitem__ = _immutable
    clear = _immutable
    pop = _immutable
    popitem = _immutable
    setdefault = _immutable
    update = _immutable
    __ior__ = _immutable

    def copy(self) -> "FrozenDict":
        return self

    def __deepcopy__(self, _memo: dict[int, Any]) -> "FrozenDict":
        return self


def freeze_json_value(value: Any) -> Any:
    """Recursively freeze JSON-like values without changing scalar semantics."""
    if isinstance(value, FrozenDict):
        return value
    if isinstance(value, Mapping):
        return FrozenDict({str(key): freeze_json_value(inner) for key, inner in value.items()})
    if isinstance(value, list):
        return tuple(freeze_json_value(item) for item in value)
    if isinstance(value, tuple):
        return tuple(freeze_json_value(item) for item in value)
    if isinstance(value, set):
        return frozenset(freeze_json_value(item) for item in value)
    return value


def freeze_mapping(value: Mapping[str, Any] | None) -> FrozenDict:
    """Freeze a mapping field while retaining normal mapping access."""
    return FrozenDict(value or {})


def revalidated_model_copy(
    model: ModelT,
    *,
    update: Mapping[str, Any] | None = None,
    deep: bool = False,
) -> ModelT:
    """Copy a frozen Pydantic model without bypassing its field validators.

    ``BaseModel.model_copy(update=...)`` intentionally trusts the update and
    skips validation. That is surprising and unsafe for models which rely on
    validators to recursively freeze mappings. Re-validating also makes an
    independently owned copy when ``deep`` is requested; immutable fields make
    the ordinary path cheap.
    """
    values = model.model_dump(mode="python", round_trip=True)
    if update:
        values.update(dict(update))
    if deep:
        values = _deep_copy_json_like(values)
    return type(model).model_validate(values)


def _deep_copy_json_like(value: Any) -> Any:
    """Copy common container values without weakening frozen mappings."""
    if isinstance(value, Mapping):
        return {key: _deep_copy_json_like(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return tuple(_deep_copy_json_like(item) for item in value)
    if isinstance(value, list):
        return [_deep_copy_json_like(item) for item in value]
    if isinstance(value, frozenset):
        return frozenset(_deep_copy_json_like(item) for item in value)
    return value
