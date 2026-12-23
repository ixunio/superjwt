"""How the claims and the headers of a token are validated: with which model, and at which
time."""

import json
import re
from dataclasses import replace
from datetime import datetime
from enum import Enum
from inspect import isclass
from typing import Any, Generic, TypeVar, overload

from pydantic import BaseModel
from pydantic_core import PydanticSerializationError

from superjwt.models import (
    DEFAULT_TIME_SETTINGS,
    TIME_SETTINGS_KEY,
    JOSEHeader,
    JWTBaseModel,
    JWTClaims,
    Operation,
    TimeSettings,
)
from superjwt.utils import describe_value, dump_json_object, seconds_between


_FUNCTION_ERROR_RE = re.compile(r"(Error calling function `[^`]*`).*", re.DOTALL)

ModelT = TypeVar("ModelT", bound=JWTBaseModel)


def construct_unvalidated(data: dict[str, Any]) -> JWTBaseModel:
    """Make an instance of JWTBaseModel from data that is not validated, whatever its names
    are.

    model_construct(**data) fails when a claim has the name of one of its arguments, and it
    would set a private attribute from a claim that has its name.
    """
    reserved = {name for name in data if name == "cls" or name.startswith("_")}
    instance = JWTBaseModel.model_construct(
        **{name: value for name, value in data.items() if name not in reserved}
    )
    assert instance.__pydantic_extra__ is not None  # the model accepts any name
    instance.__pydantic_extra__.update({name: data[name] for name in reserved})
    return instance


class ValidationConfig(Generic[ModelT]):
    """How to validate claims: with which model, and how time is checked.

    What is not given has its default value: the model and the settings of the claims when
    they are an instance of a model, otherwise JWTClaims and the settings of SuperJWT. To
    check nothing but the signature, use Validation.DISABLE.
    """

    # for type checkers: decode() returns an instance of the model
    @overload
    def __init__(
        self: "ValidationConfig[JWTClaims]",
        *,
        model: None = None,
        now: datetime | None = None,
        leeway: float | None = None,
        allow_future_iat: bool | None = None,
    ) -> None: ...

    @overload
    def __init__(
        self,
        *,
        model: type[ModelT],
        now: datetime | None = None,
        leeway: float | None = None,
        allow_future_iat: bool | None = None,
    ) -> None: ...

    def __init__(
        self,
        *,
        model: type[Any] | None = None,
        now: datetime | None = None,
        leeway: float | None = None,
        allow_future_iat: bool | None = None,
    ) -> None:
        if model is not None and not (isclass(model) and issubclass(model, JWTBaseModel)):
            raise TypeError(
                "Validation model must be a class inheriting from JWTBaseModel"
            )
        self.model: type[JWTBaseModel] | None = model
        self.now = now
        self.leeway = leeway
        self.allow_future_iat = allow_future_iat
        self._complete(DEFAULT_TIME_SETTINGS)  # refuses a wrong setting

    def _complete(self, settings: TimeSettings) -> TimeSettings:
        """Get these settings, with the ones of this configuration in their place."""
        given: dict[str, Any] = {
            "now": self.now,
            "leeway": self.leeway,
            "allow_future_iat": self.allow_future_iat,
        }
        given = {name: value for name, value in given.items() if value is not None}
        return replace(settings, **given) if given else settings


class Validation(Enum):
    """What to do with claims or headers when no model is given: validate them with the
    default model, or not at all."""

    DEFAULT = "default"
    DISABLE = "disable"


ClaimsValidation = type[JWTBaseModel] | ValidationConfig[Any] | Validation
HeadersValidation = type[JOSEHeader] | Validation


def _choose_model(
    validation: object, default: type[ModelT], base: type[ModelT], expected: str
) -> type[ModelT] | None:
    if validation is Validation.DEFAULT:
        return default
    if validation is Validation.DISABLE:
        return None
    if isclass(validation) and issubclass(validation, base):
        return validation
    raise TypeError(f"{expected}, not {describe_value(validation)}")


def choose_claims_validation(
    validation: ClaimsValidation, claims: object = None
) -> tuple[type[JWTBaseModel] | None, TimeSettings]:
    """Get the model that validates claims, or None for no validation, and how time is
    checked. An instance of a model brings its own ones, for what is not chosen."""
    default: type[JWTBaseModel] = JWTClaims
    settings = DEFAULT_TIME_SETTINGS
    if isinstance(claims, JWTBaseModel):
        default, settings = type(claims), claims._get_time_settings()
    if isinstance(validation, ValidationConfig):
        return validation.model or default, validation._complete(settings)
    model = _choose_model(
        validation,
        default,
        JWTBaseModel,
        "'validation' must be a class inheriting from JWTBaseModel, a ValidationConfig, "
        "Validation.DEFAULT or Validation.DISABLE",
    )
    return model, settings


def choose_headers_validation(
    validation: HeadersValidation, headers: object = None
) -> type[JOSEHeader] | None:
    """Get the model that validates headers, or None for no validation."""
    default = type(headers) if isinstance(headers, JOSEHeader) else JOSEHeader
    return _choose_model(
        validation,
        default,
        JOSEHeader,
        "'headers_validation' must be a class inheriting from JOSEHeader, "
        "Validation.DEFAULT or Validation.DISABLE",
    )


def validate(
    data: JWTBaseModel | dict[str, Any],
    model: type[ModelT],
    operation: Operation,
    settings: TimeSettings = DEFAULT_TIME_SETTINGS,
) -> ModelT:
    """Validate claims or headers, and get them in a new instance of the model."""
    context = {"operation": operation, TIME_SETTINGS_KEY: settings}
    if isinstance(data, JWTBaseModel):
        if type(data) is model:
            return data._get_validated_copy(context)
        data = data._to_token_dict()  # another model reads what the token would have
    return model.model_validate(data, context=context)


def write_json(
    data: JWTBaseModel | dict[str, Any],
    model: type[JWTBaseModel] | None = None,
    settings: TimeSettings = DEFAULT_TIME_SETTINGS,
) -> str:
    """Write claims or headers as they are in a token, once a model accepts them, if there is
    one. Any fault raises a ValueError.

    An instance of this model is checked, then written as it is: its validators have already
    changed what they had to, and some of them would change it twice.
    """
    try:
        if model is None:
            return dump_json_object(data) if isinstance(data, dict) else data.to_json()

        checked = validate(data, model, Operation.ENCODE, settings)
        if isinstance(data, JWTBaseModel) and type(data) is model:
            _refuse_dict_for_model(data, checked)
            text = data.to_json()
        else:
            text = checked.to_json()
    except PydanticSerializationError as e:
        # after the name of a function, what it says can have the value
        raise ValueError(_FUNCTION_ERROR_RE.sub(r"\1", str(e))) from None
    for claims in (checked, data):
        if isinstance(claims, JWTClaims) and type(claims) is model:
            _check_written_dates(text, claims)
    return text


def _refuse_dict_for_model(value: Any, checked: Any) -> None:
    """Refuse an instance where a dict was put in the place of a model: it was checked by the
    names of the fields, which are not the ones that it would be signed with."""
    if isinstance(checked, BaseModel):
        if isinstance(value, dict):
            raise ValueError(f"A dict is in the place of a {type(checked).__name__}")
        for name, inside in checked.__dict__.items():
            _refuse_dict_for_model(getattr(value, name, None), inside)
    elif isinstance(checked, (list, tuple)) and isinstance(value, (list, tuple)):
        for item, inside in zip(value, checked, strict=False):
            _refuse_dict_for_model(item, inside)
    elif isinstance(checked, dict) and isinstance(value, dict):
        for key, inside in checked.items():
            _refuse_dict_for_model(value.get(key), inside)


def _check_written_dates(text: str, claims: JWTClaims) -> None:
    """Check that the dates of a token are the ones of these claims. A model can give a date
    to replace None, or write it in another way."""
    written = json.loads(text)
    for name in claims._checked_names:
        date, date_written = getattr(claims, name), written.get(name)
        if date is None and date_written is None:
            continue
        if (
            date is None
            or date_written is None
            or abs(seconds_between(date_written, date)) >= 1  # it can lose its decimals
        ):
            raise ValueError(f"'{name}' claim is not written as it was checked")
