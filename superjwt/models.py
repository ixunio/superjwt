"""The models of what a token contains: JOSEHeader for its headers, JWTClaims for its claims."""

import math
from collections import Counter
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from enum import Enum
from types import UnionType
from typing import Annotated, Any, ClassVar, Self, Union, get_args, get_origin
from weakref import WeakKeyDictionary

from pydantic import (
    AliasChoices,
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    FailFast,
    Field,
    FutureDatetime,
    NaiveDatetime,
    PastDatetime,
    PlainSerializer,
    PrivateAttr,
    ValidationInfo,
    field_validator,
    model_validator,
)

from superjwt.algorithms import ALGORITHM_NAMES
from superjwt.exceptions import TokenExpiredError, TokenNotYetValidError
from superjwt.utils import describe_value, seconds_between


DEFAULT_LEEWAY_SECONDS: float = 5.0
DEFAULT_ALLOW_FUTURE_IAT: bool = False


@dataclass(frozen=True)
class TimeSettings:
    """How the caller wants time to be checked.

    It is kept apart from the claims, in a private attribute of the models and in the
    context of a validation, so that no name in a token leads to it. A token cannot hold an
    instance of this class either.
    """

    now: datetime | None = None
    leeway: float = DEFAULT_LEEWAY_SECONDS
    allow_future_iat: bool = DEFAULT_ALLOW_FUTURE_IAT

    def __post_init__(self) -> None:
        """Refuse a setting that would turn off the checks of time, or make them fail."""
        if self.now is not None and not isinstance(self.now, datetime):
            raise TypeError("Current time must be a datetime or None")
        if isinstance(self.leeway, bool) or not isinstance(self.leeway, (int, float)):
            raise TypeError("Leeway must be a number of seconds")
        if not 0 <= self.leeway < math.inf:  # also False for NaN
            raise ValueError("Leeway must be a finite number of seconds, zero or more")
        if not isinstance(self.allow_future_iat, bool):
            raise TypeError("allow_future_iat must be a bool")

    def get_now(self) -> datetime:
        return datetime.now(UTC) if self.now is None else self.now


DEFAULT_TIME_SETTINGS = TimeSettings()
TIME_SETTINGS_KEY = "time_settings"  # in the context of a validation


Path = tuple[str | int, ...]


def get_paths_read(model: type[BaseModel]) -> dict[str, list[Path]]:
    """Get for each field the places in a token that can give its value, by order of
    priority: ("exp",) for the claim 'exp', ("meta", "exp") for what is inside 'meta'."""
    config = model.model_config
    by_alias = config.get("validate_by_alias") is not False
    by_name = config.get("populate_by_name") or config.get("validate_by_name")
    paths_read: dict[str, list[Path]] = {}
    for name, field in model.model_fields.items():
        alias = field.validation_alias
        if alias is None or not by_alias:
            paths_read[name] = [(name,)]
            continue
        choices = alias.choices if isinstance(alias, AliasChoices) else [alias]
        paths_read[name] = [
            (choice,) if isinstance(choice, str) else tuple(choice.path)
            for choice in choices
        ]
        if by_name:
            paths_read[name].append((name,))
    return paths_read


def get_names_written(model: type[BaseModel]) -> dict[str, str]:
    """Get for each field, also a computed one, the name that it has in a token."""
    names = {
        name: field.serialization_alias or name
        for name, field in model.model_fields.items()
        if not field.exclude
    }
    for name, computed_field in model.model_computed_fields.items():
        names[name] = computed_field.alias or name
    return names


def get_fields_by_name(model: type[BaseModel]) -> dict[str, str]:
    """Get for each name of a model the field that it belongs to: the name of a field, also a
    computed one, and the name that it has in a token."""
    names_written = get_names_written(model)
    return {
        name: field
        for field in (*model.model_computed_fields, *model.model_fields)
        for name in (field, names_written.get(field, field))
    }


def _has_infinite_number(value: Any) -> bool:
    if isinstance(value, float):
        return not math.isfinite(value)
    if isinstance(value, dict):
        return any(map(_has_infinite_number, value.values()))
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(map(_has_infinite_number, value))
    return False


class JWTBaseModel(BaseModel):
    """Base class of the models for claims and headers.

    It accepts names that it does not declare. It does not check 'exp', 'nbf' and 'iat':
    inherit from JWTClaims for claims with dates.
    """

    model_config = {
        "extra": "allow",
        "revalidate_instances": "always",
        # values can be personal data, and the text of an error often ends up in logs
        "hide_input_in_errors": True,
    }

    # the registered names that a subclass must read and write as they are, to check them
    _checked_names: ClassVar[tuple[str, ...]] = ()

    _superjwt_time_settings: TimeSettings = PrivateAttr(
        default_factory=lambda: DEFAULT_TIME_SETTINGS
    )

    # pydantic does not allow a field whose name starts with an underscore: these two methods
    # cannot be replaced by a claim, unlike the 'now' property

    def _get_time_settings(self) -> TimeSettings:
        settings = self._superjwt_time_settings
        # model_construct() can set a private attribute, to a value of another type
        return settings if isinstance(settings, TimeSettings) else DEFAULT_TIME_SETTINGS

    def _get_now(self) -> datetime:
        return self._get_time_settings().get_now()

    @model_validator(mode="after")
    def _check_model(self) -> Self:
        """Refuse a model that would not check a registered name.

        This is not done when the class is created: pydantic can complete it later.
        """
        model = type(self)
        if model not in _checked_models:
            refuse_unchecked_model(model)
            _checked_models[model] = get_fields_by_name(model)
        return self

    @model_validator(mode="after")
    def _check_repeated_names(self, info: ValidationInfo) -> Self:
        """Look for a value under a name of this model that the model does not read: the one
        of a computed field, or of a field that has another name in a token. Nothing has
        validated it, but to_dict() and to_json() would give it instead of the right one, or
        beside it."""
        is_from_token = (info.context or {}).get("operation") == Operation.DECODE
        for name in self._get_repeated_names():
            model = type(self)
            field = _checked_models[model][name]
            # a token can have any name, but the caller would lose a claim without a word
            if field in model.model_fields and not is_from_token:
                raise ValueError(_explain_repeated_name(model, field, name))
            assert self.model_extra is not None
            del self.model_extra[name]
        return self

    def _get_repeated_names(self) -> set[str]:
        """Get the names of this model that are also among the ones that it does not declare."""
        if not self.model_extra:
            return set()
        model = type(self)
        names = _checked_models.get(model) or get_fields_by_name(model)
        return self.model_extra.keys() & names.keys()

    def revalidate(self, context: dict[str, Any] | None = None) -> None:
        """Validate the values again, for an instance that was changed or not validated."""
        self._get_validated_copy(
            {TIME_SETTINGS_KEY: self._get_time_settings(), **(context or {})}
        )

    def _get_validated_copy(self, context: dict[str, Any]) -> Self:
        for name in self._get_repeated_names():
            if name in type(self).model_fields:  # model_construct() does not refuse it
                raise ValueError(_explain_repeated_name(type(self), name, name))
        # by the names of the fields: a model can read and write a claim under two names. And
        # without what it computes
        values = self.model_dump(
            exclude_none=True, by_alias=False, round_trip=True, warnings=False
        )
        return self.model_validate(values, context=context, by_alias=False, by_name=True)

    # without the warnings of pydantic, which show the values

    def to_dict(self) -> dict[str, Any]:
        """Get the values by the names of the fields of the model."""
        return self.model_dump(exclude_none=True, by_alias=False, warnings=False)

    def to_json(self) -> str:
        """Get the JSON text that encode() signs, with the names that a token has: the alias
        of a field, if it has one."""
        text = self.model_dump_json(exclude_none=True, by_alias=True, warnings=False)
        # pydantic writes NaN and Infinity as null, which would change what the token says, or
        # as they are, which is not JSON. A model can choose to write them as a text
        if (
            any(word in text for word in ("null", "NaN", "Infinity"))
            and self.model_config.get("ser_json_inf_nan") != "strings"
            and _has_infinite_number(self._to_token_dict())
        ):
            raise ValueError("NaN and Infinity are not valid in JSON")
        if not text.startswith("{"):  # a model can have its own serializer
            raise ValueError("A model must be written as a JSON object")
        repeated = self._get_repeated_names()
        if repeated and repeated & {*get_names_written(type(self)).values()}:
            raise ValueError("A name is repeated in a JSON object")
        return text

    def _to_token_dict(self) -> dict[str, Any]:
        """Get the values by the names that a token has."""
        return self.model_dump(exclude_none=True, by_alias=True, warnings=False)

    def spoof_time(self, set_now: datetime | None) -> None:
        """Choose the current time, for a test. None for the real one."""
        self._superjwt_time_settings = replace(self._get_time_settings(), now=set_now)


class Operation(str, Enum):
    """What a validation is for: claims to sign, or the claims of a token.

    A validator of a model finds it in info.context["operation"].
    """

    ENCODE = "encode"
    DECODE = "decode"


# https://www.rfc-editor.org/rfc/rfc7515#section-4.1
REGISTERED_HEADERS = frozenset(
    (
        "alg",
        "crit",
        "cty",
        "jku",
        "jwk",
        "kid",
        "typ",
        "x5c",
        "x5t",
        "x5t#S256",
        "x5u",
    )
)


# In the two models below, alias and alias_priority=2 keep the registered names: an
# alias_generator in a subclass would rename them, and nothing would check them any more.


class JOSEHeader(JWTBaseModel):
    """The headers of a token (RFC 7515). Inherit from it to declare your own headers."""

    _checked_names = ("alg", "crit")

    alg: Annotated[
        str,
        Field(
            alias="alg",
            alias_priority=2,
            description="algorithm - the algorithm used to sign the JWT",
        ),
    ]

    typ: Annotated[
        str | None,
        Field(
            alias="typ",
            alias_priority=2,
            description="type - the type of the payload contained in the JWT",
        ),
    ] = "JWT"

    kid: Annotated[
        str | None,
        Field(
            alias="kid",
            alias_priority=2,
            description="key ID - a hint indicating which key was used to secure the JWT",
        ),
    ] = None

    # FailFast: headers are read before the signature is verified, and thousands of errors
    # would be long to describe
    crit: Annotated[
        Annotated[list[str], FailFast()] | None,
        Field(
            alias="crit",
            alias_priority=2,
            description="Critical headers - a list of header parameters that must be understood and processed",
        ),
    ] = None

    @field_validator("alg")
    @classmethod
    def validate_alg(cls, value: str) -> str:
        """Refuse what is not the name of an algorithm."""
        # a model of the caller can accept another type
        if not isinstance(value, str) or value not in ALGORITHM_NAMES:
            raise ValueError(f"{describe_value(value)} is not a valid algorithm")

        return value

    @model_validator(mode="after")
    def validate_crit(self) -> Self:
        """Refuse a critical header that nobody processes (RFC 7515, section 4.1.11).

        SuperJWT has no extension of its own: a critical header is only understood when the
        model declares it. That the token has this header is checked in jws.py.
        """
        if self.crit is None:
            return self

        # empty list is forbidden. A model of the caller can accept another type
        if (
            not isinstance(self.crit, list)
            or len(self.crit) == 0
            or not all(isinstance(el, str) for el in self.crit)
        ):
            raise ValueError("'crit' header must be a non-empty list of strings")
        if len(set(self.crit)) != len(self.crit):
            raise ValueError("'crit' header must not repeat a name")

        declared = {
            path[0]
            for paths in get_paths_read(type(self)).values()
            for path in paths
            if len(path) == 1
        }
        for el in self.crit:
            if el in REGISTERED_HEADERS:
                raise ValueError(
                    f"'crit' header must not list the standard header {describe_value(el)}"
                )
            if el == "b64":
                raise ValueError("'crit' header lists 'b64', which is not supported")
            if el not in declared:
                raise ValueError(
                    f"'crit' header lists {describe_value(el)}, which is not declared in "
                    f"{type(self).__name__}"
                )

        return self


def write_date_as_int(value: datetime | int | float) -> int:
    return int(value.timestamp() if isinstance(value, datetime) else value)


def write_date_as_float(value: datetime | int | float) -> float:
    return float(value.timestamp() if isinstance(value, datetime) else value)


EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def read_date(value: Any, info: ValidationInfo) -> Any:
    """Read a date of a token as RFC 7519 defines it: a number of seconds, nothing else.

    pydantic alone reads a large number as milliseconds. In a token, it would also accept a
    text, which can be without a timezone.
    """
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return EPOCH + timedelta(seconds=value)
        except (OverflowError, ValueError):
            raise ValueError("Timestamp in seconds is out of range") from None
    if value is None or isinstance(value, datetime):
        return value
    if info.context and info.context.get("operation") == Operation.DECODE:
        raise ValueError("Date in a token must be a number of seconds")
    return value


_DATE_READER = BeforeValidator(read_date)

# a date, written in a token as a whole number of seconds, or with its decimals
JWTDatetimeInt = Annotated[datetime, _DATE_READER, PlainSerializer(write_date_as_int)]
JWTDatetimeFloat = Annotated[datetime, _DATE_READER, PlainSerializer(write_date_as_float)]


class JWTClaims(JWTBaseModel):
    """The registered claims (RFC 7519), and the checks of their dates.

    Inherit from it to declare your own claims. An expired token is refused, but the issuer
    and the audience are only checked by a model that asks for them.
    """

    _checked_names = ("exp", "nbf", "iat")

    iss: Annotated[
        str | None,
        Field(
            alias="iss", alias_priority=2, description="issuer - the issuer of the JWT"
        ),
    ] = None
    sub: Annotated[
        str | None,
        Field(
            alias="sub",
            alias_priority=2,
            description="subject - the subject of the JWT (the user)",
        ),
    ] = None
    aud: Annotated[
        str | Annotated[list[str], FailFast()] | None,
        Field(
            alias="aud",
            alias_priority=2,
            description="audience - the recipient for which the JWT is intended",
        ),
    ] = None
    iat: Annotated[
        JWTDatetimeInt | None,
        Field(
            alias="iat",
            alias_priority=2,
            description="issued at time - the time at which the JWT was issued",
        ),
    ] = None
    nbf: Annotated[
        JWTDatetimeInt | None,
        Field(
            alias="nbf",
            alias_priority=2,
            description="not before time - the time before which the JWT must not be accepted",
        ),
    ] = None
    exp: Annotated[
        JWTDatetimeInt | None,
        Field(
            alias="exp",
            alias_priority=2,
            description="expiration time - the time after which the JWT expires",
        ),
    ] = None
    jti: Annotated[
        str | None,
        Field(
            alias="jti",
            alias_priority=2,
            description="JWT ID - a unique identifier for the JWT",
        ),
    ] = None

    @property
    def now(self) -> datetime:
        """The current time, or the one chosen with spoof_time()."""
        return self._get_now()

    def set_leeway(self, leeway_seconds: float) -> None:
        """Set how many seconds of difference between two clocks are accepted."""
        self._superjwt_time_settings = replace(
            self._get_time_settings(), leeway=leeway_seconds
        )

    def allow_future_iat(self) -> None:
        """Accept an 'iat' in the future."""
        self._superjwt_time_settings = replace(
            self._get_time_settings(), allow_future_iat=True
        )

    def disallow_future_iat(self) -> None:
        """Refuse an 'iat' in the future, as by default."""
        self._superjwt_time_settings = replace(
            self._get_time_settings(), allow_future_iat=False
        )

    @model_validator(mode="after")
    def validate_time_integrity(self, info: ValidationInfo) -> Self:
        """Check that the dates agree with each other, and with the current time."""
        context = info.context or {}
        operation = context.get("operation")

        # the caller's settings are for this model and for the claims models inside it, and
        # the instance keeps them
        settings = context.get(TIME_SETTINGS_KEY)
        if not isinstance(settings, TimeSettings):
            settings = self._get_time_settings()
        elif settings is not DEFAULT_TIME_SETTINGS:
            self._superjwt_time_settings = settings
        now = settings.get_now()
        leeway = settings.leeway

        # check nbf >= iat, for a token that is being made. RFC 7519 does not ask for it, and
        # some issuers write an earlier nbf for the clocks that are late
        if (
            operation != Operation.DECODE
            and self.nbf is not None
            and self.iat is not None
        ):
            # in whole seconds, since one of them can be written without its decimals
            if seconds_between(self.nbf, self.iat) <= -1:
                raise ValueError(
                    "'nbf' claim must be greater than or equal to 'iat' claim"
                )

        # check nbf < exp (token must be valid for some period)
        if self.nbf is not None and self.exp is not None:
            if seconds_between(self.nbf, self.exp) >= 0:
                raise ValueError("'nbf' claim must be less than 'exp' claim")

        # check iat <= now, modulo leeway
        if self.iat is not None and not settings.allow_future_iat:
            if seconds_between(self.iat, now) > leeway:
                raise ValueError("'iat' claim must not be in the future")

        # check nbf <= now, modulo leeway
        if operation == Operation.DECODE:
            if self.nbf is not None:
                if seconds_between(self.nbf, now) > leeway:
                    raise TokenNotYetValidError()

        # check exp > now, modulo leeway
        if self.exp is not None:
            if seconds_between(now, self.exp) >= leeway:
                raise TokenExpiredError()

        return self

    def with_issued_at(self) -> Self:
        """Get a copy issued now. If it has an expiration too, it moves with it, so that the
        claims are valid for as long as before."""
        # model_construct() can leave out a claim that the model requires
        iat = getattr(self, "iat", None)
        exp = getattr(self, "exp", None)
        now = self._get_now()
        if exp is not None and iat is not None:
            return self.model_copy(update={"iat": now, "exp": now + (exp - iat)})

        return self.model_copy(update={"iat": now})

    def with_expiration(
        self,
        *,
        minutes: float | None = None,
        hours: float | None = None,
        days: float | None = None,
    ) -> Self:
        """Get a copy which expires after the sum of these durations, from now. If it has the
        date when it was issued, this date becomes now too."""
        durations = [delta for delta in (minutes, hours, days) if delta is not None]
        if not durations:
            raise ValueError("Expiration needs a number of minutes, hours, or days")
        for delta in durations:
            if isinstance(delta, bool) or not isinstance(delta, (int, float)):
                raise TypeError(
                    "Expiration minutes, hours, and days must be valid numbers"
                )
            if not 0 < delta < math.inf:
                raise ValueError(
                    "Expiration minutes, hours, and days must be positive numbers"
                )
        now = self._get_now()
        exp_time = now + timedelta(minutes=minutes or 0, hours=hours or 0, days=days or 0)

        if getattr(self, "iat", None) is not None:
            return self.model_copy(update={"iat": now, "exp": exp_time})
        return self.model_copy(update={"exp": exp_time})


####################################################################
# models that would not check a registered name

# the models that were checked, with what get_fields_by_name() says of them
_checked_models: WeakKeyDictionary[type[JWTBaseModel], dict[str, str]] = (
    WeakKeyDictionary()
)


def refuse_unchecked_model(model: type[JWTBaseModel]) -> None:
    """Raise a TypeError for a model with which a registered name would silently not be
    checked. It is a mistake in the code of the caller."""
    if model.__init__ is not JWTBaseModel.__init__:
        raise TypeError(
            f"{model.__name__} has its own __init__(), which pydantic calls without the "
            "settings of the validation: use a validator or a class method instead"
        )

    paths_read, names_written = get_paths_read(model), get_names_written(model)
    for name in model._checked_names:
        # first place read: another one would win over it
        if paths_read.get(name, [])[:1] != [(name,)] or names_written.get(name) != name:
            raise TypeError(
                f"{model.__name__} does not read and write {name!r} under its own name, so "
                f"it would not be checked: declare it as a field with alias={name!r}"
            )
    for name, count in Counter(names_written.values()).items():
        if count > 1:
            raise TypeError(
                f"{model.__name__} has several fields written as {name!r}, a name that a "
                "token must only have once"
            )

    dates = JWTClaims._checked_names
    if issubclass(model, JWTClaims):
        for name in dates:
            field = model.model_fields[name]
            if _is_plain_date(field.annotation, field.metadata):
                raise TypeError(
                    f"{model.__name__} must declare {name!r} as a JWTDatetimeInt or a "
                    "JWTDatetimeFloat: a datetime is not written as a number of seconds"
                )
    elif not issubclass(model, JOSEHeader):
        first_names = {path[0] for paths in paths_read.values() for path in paths}
        for name in dates:
            if name in first_names or name in names_written.values():
                raise TypeError(
                    f"{model.__name__} has {name!r} but does not check it: it must "
                    "inherit from JWTClaims"
                )


def _explain_repeated_name(model: type[BaseModel], field: str, name: str) -> str:
    paths = get_paths_read(model)[field]
    if (name,) in paths:
        return f"{name!r} is given twice: it is also the field {field!r}"
    read = ".".join(map(str, paths[0]))
    return f"{name!r} must be given as {read!r}, the name that {model.__name__} reads"


_PLAIN_DATES = (datetime, AwareDatetime, NaiveDatetime, PastDatetime, FutureDatetime)


def _is_plain_date(annotation: Any, metadata: Any) -> bool:
    """Whether a type is a date that pydantic reads and writes in its own way."""
    alias = get_origin(annotation)
    if getattr(getattr(alias, "__value__", None), "__parameters__", ()):
        # a name given with "type Name[T] = ..."
        return _is_plain_date(alias.__value__[get_args(annotation)], metadata)
    # what is behind a name given with "type Name = ...", a NewType or a TypeVar
    for attribute in ("__value__", "__supertype__", "__bound__"):
        if hasattr(annotation, attribute):
            return _is_plain_date(getattr(annotation, attribute), metadata)
    if get_origin(annotation) is Annotated:
        return _is_plain_date(annotation.__origin__, annotation.__metadata__)
    if get_origin(annotation) in (Union, UnionType):
        return any(_is_plain_date(choice, metadata) for choice in get_args(annotation))
    return annotation in _PLAIN_DATES and _DATE_READER not in metadata
