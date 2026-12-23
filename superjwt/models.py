"""The models of what a token contains: JOSEHeader for its headers, JWTClaims for its claims."""

import math
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Annotated, Any, ClassVar, Self, get_args, get_origin
from weakref import WeakSet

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

from superjwt.algorithms import Alg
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


def get_names_read(model: type[BaseModel]) -> dict[str, list[str]]:
    """Get for each field the names in a token that can give its value, by order of
    priority."""
    config = model.model_config
    by_alias = config.get("validate_by_alias") is not False
    by_name = config.get("populate_by_name") or config.get("validate_by_name")
    names_read = {}
    for name, field in model.model_fields.items():
        alias = field.validation_alias
        if alias is None or not by_alias:
            names_read[name] = [name]
            continue
        choices = alias.choices if isinstance(alias, AliasChoices) else [alias]
        names = [choice for choice in choices if isinstance(choice, str)]
        names_read[name] = [*names, name] if by_name else names
    return names_read


def get_names_written(model: type[BaseModel]) -> dict[str, str]:
    """Get for each field the name that it has in a token."""
    return {
        name: field.serialization_alias or name
        for name, field in model.model_fields.items()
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
        if type(self) not in _checked_models:
            refuse_unchecked_model(type(self))
            _checked_models.add(type(self))
        return self

    @model_validator(mode="after")
    def _forget_repeated_names(self) -> Self:
        """Forget what a token has under a name that this model gives to something else: to
        a computed field, or to a field that it reads under another name. Otherwise to_dict()
        and to_json() would give this value, which nothing has validated, or both."""
        if not self.model_extra:
            return self
        model = type(self)
        names = {*model.model_fields, *get_names_written(model).values()}
        for name, computed_field in model.model_computed_fields.items():
            names.update((name, computed_field.alias or name))
        for name in names.intersection(self.model_extra):
            del self.model_extra[name]
        return self

    def revalidate(self, context: dict[str, Any] | None = None) -> None:
        """Validate the values again, for an instance that was changed or not validated."""
        self.model_validate(
            {**(self.model_extra or {}), **self.__dict__},
            context={TIME_SETTINGS_KEY: self._get_time_settings(), **(context or {})},
            by_alias=False,
            by_name=True,
        )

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
        """Validate that the algorithm is a valid algorithm name and normalize to string."""

        # Check if it's a valid algorithm. A model of the caller can accept another type
        if not isinstance(value, str) or value not in Alg.__members__:
            raise ValueError(f"{describe_value(value)} is not a valid algorithm")

        return value

    @model_validator(mode="after")
    def validate_crit(self) -> Self:
        """Refuse a critical header that nobody processes (RFC 7515, section 4.1.11).

        SuperJWT has no extension of its own: a critical header is only understood when the
        model declares it.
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

        extensions = self._get_extensions()
        for el in self.crit:
            if el in REGISTERED_HEADERS:
                raise ValueError(
                    f"'crit' header must not list the standard header {describe_value(el)}"
                )
            if el in extensions:
                if el == "b64":
                    raise ValueError("'crit' header lists 'b64', which is not supported")
                if extensions[el] is not None:
                    continue
            elif el in (self.model_extra or {}):
                raise ValueError(
                    f"'crit' header lists {describe_value(el)}, which is not declared in "
                    f"{type(self).__name__}"
                )
            raise ValueError(f"'crit' header missing {describe_value(el)}")

        return self

    def _get_extensions(self) -> dict[str, Any]:
        """Get the values of the headers that the model declares, by their name in a token."""
        return {
            read: getattr(self, name) if name in self.model_fields_set else None
            for name, names in get_names_read(type(self)).items()
            for read in names
        }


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

_checked_models: WeakSet[type[JWTBaseModel]] = WeakSet()


def refuse_unchecked_model(model: type[JWTBaseModel]) -> None:
    """Raise a TypeError for a model with which a registered name would silently not be
    checked. It is a mistake in the code of the caller."""
    if model.__init__ is not JWTBaseModel.__init__:
        raise TypeError(
            f"{model.__name__} has its own __init__(), which pydantic calls without the "
            "settings of the validation: use a validator or a class method instead"
        )

    names_read, names_written = get_names_read(model), get_names_written(model)
    for name in model._checked_names:
        # first name read: another one would win over it
        if names_read.get(name, [])[:1] != [name] or names_written[name] != name:
            raise TypeError(
                f"{model.__name__} does not read and write {name!r} under its own name, so "
                f"it would not be checked: declare it as a field with alias={name!r}"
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
        for name in dates:
            if name in names_written.values() or any(
                name in names for names in names_read.values()
            ):
                raise TypeError(
                    f"{model.__name__} has {name!r} but does not check it: it must "
                    "inherit from JWTClaims"
                )


_PLAIN_DATES = (datetime, AwareDatetime, NaiveDatetime, PastDatetime, FutureDatetime)


def _is_plain_date(annotation: Any, metadata: Any) -> bool:
    """Whether a type is a date that pydantic reads and writes in its own way."""
    if get_origin(annotation) is Annotated:
        return _is_plain_date(annotation.__origin__, annotation.__metadata__)
    if annotation in _PLAIN_DATES:
        return _DATE_READER not in metadata
    return any(_is_plain_date(choice, metadata) for choice in get_args(annotation))
