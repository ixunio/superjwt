import math
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from enum import Enum
from inspect import isclass
from typing import Annotated, Any, Final, Generic, Self, TypeVar, overload
from weakref import WeakSet

from pydantic import (
    AliasChoices,
    BaseModel,
    BeforeValidator,
    Field,
    PlainSerializer,
    PrivateAttr,
    ValidationInfo,
    field_validator,
    model_validator,
)

from superjwt.exceptions import (
    TokenExpiredError,
    TokenNotYetValidError,
)
from superjwt.shared import VALID_ALGORITHMS
from superjwt.utils import delta_datetime_timestamp, dump_json_object, show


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
            raise ValueError("Leeway must be a non-negative float, and not infinite")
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
    model_config = {
        "extra": "allow",
        "revalidate_instances": "always",
        # values can be personal data, and the text of an error often ends up in logs
        "hide_input_in_errors": True,
    }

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
    def _forget_repeated_values(self) -> Self:
        """Forget what a token has under a name that this model writes itself, for a computed
        field or for a field that it reads under another name. A name would be written twice,
        and whoever reads the token would not see the value of the field."""
        if not self.model_extra:
            return self
        model = type(self)
        names = {
            written
            for name, written in get_names_written(model).items()
            if getattr(self, name) is not None
        }
        names.update(
            field.alias or name for name, field in model.model_computed_fields.items()
        )
        for name in names.intersection(self.model_extra):
            del self.model_extra[name]
        return self

    def revalidate(self, context: dict[str, Any] | None = None) -> None:
        """Re-validate the pydantic instance against its own model."""
        # not the instance itself: pydantic would look for the names of a token in it
        names = {
            name: names[0] for name, names in get_names_read(type(self)).items() if names
        }
        values = {**(self.model_extra or {}), **self.__dict__}
        self.model_validate(
            {names.get(name, name): value for name, value in values.items()},
            context={TIME_SETTINGS_KEY: self._get_time_settings(), **(context or {})},
        )

    # without the warnings of pydantic, which show the values

    def to_dict(self) -> dict[str, Any]:
        """Get the values by the names of the fields of the model."""
        # not the value that a token has under the name of a field with an alias
        repeated = type(self).model_fields.keys() & (self.model_extra or {}).keys()
        data = self.model_copy() if repeated else self
        for name in repeated:
            del (data.model_extra or {})[name]
        return data.model_dump(exclude_none=True, warnings=False)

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

    def _to_dict_to_validate(self) -> dict[str, Any]:
        """Get the values of the token by the names that this model reads, which can be
        different from the ones that it writes, and without what it computes."""
        data = self.model_dump(
            exclude_none=True, by_alias=True, round_trip=True, warnings=False
        )
        written, read = get_names_written(type(self)), get_names_read(type(self))
        names = {written[name]: names[0] for name, names in read.items() if names}
        return {names.get(name, name): value for name, value in data.items()}

    def spoof_time(self, set_now: datetime | None) -> None:
        """Spoof the current time for testing purposes. Set to None to disable spoofing."""
        self._superjwt_time_settings = replace(self._get_time_settings(), now=set_now)


class Operation(str, Enum):
    """Flags to indicate the operation type for validation context."""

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


class JOSEHeader(JWTBaseModel):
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

    crit: Annotated[
        list[str] | None,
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
        if not isinstance(value, str) or value not in VALID_ALGORITHMS:
            raise ValueError(f"{show(value)} is not a valid algorithm")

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
                    f"'crit' header must not list the standard header {show(el)}"
                )
            if el in extensions:
                if el == "b64":
                    raise ValueError("'crit' header lists 'b64', which is not supported")
                if extensions[el] is not None:
                    continue
            elif el in (self.model_extra or {}):
                raise ValueError(
                    f"'crit' header lists {show(el)}, which is not declared in "
                    f"{type(self).__name__}"
                )
            raise ValueError(f"'crit' header missing {show(el)}")

        return self

    def _get_extensions(self) -> dict[str, Any]:
        """Get the values of the headers that the model declares, by their name in a token."""
        return {
            read: getattr(self, name) if name in self.model_fields_set else None
            for name, names in get_names_read(type(self)).items()
            for read in names
        }


def serialize_jwtdatetime_timestamp_to_int(value: datetime | int | float) -> int:
    if isinstance(value, (int, float)):
        return int(value)
    else:
        return int(value.timestamp())


def serialize_jwtdatetime_timestamp_to_float(value: datetime | int | float) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    else:
        return value.timestamp()


EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def validate_jwtdatetime(value: Any, info: ValidationInfo) -> Any:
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


JWTDatetimeInt = Annotated[
    datetime,
    BeforeValidator(validate_jwtdatetime),
    PlainSerializer(serialize_jwtdatetime_timestamp_to_int),
]
JWTDatetimeFloat = Annotated[
    datetime,
    BeforeValidator(validate_jwtdatetime),
    PlainSerializer(serialize_jwtdatetime_timestamp_to_float),
]


class JWTClaims(JWTBaseModel):
    """
    JWT standard claims as per RFC 7519.
    """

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
        str | list[str] | None,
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
        """Get the current time."""
        return self._get_now()

    def set_leeway(self, leeway_seconds: float) -> None:
        """Set the leeway (in seconds) for time-based claim validations."""
        self._superjwt_time_settings = replace(
            self._get_time_settings(), leeway=leeway_seconds
        )

    def allow_future_iat(self) -> None:
        """Allow 'iat' claim to be in the future (disable the check)."""
        self._superjwt_time_settings = replace(
            self._get_time_settings(), allow_future_iat=True
        )

    def disallow_future_iat(self) -> None:
        """Disallow 'iat' claim to be in the future (enable the check)."""
        self._superjwt_time_settings = replace(
            self._get_time_settings(), allow_future_iat=False
        )

    @model_validator(mode="after")
    def validate_time_integrity(self, info: ValidationInfo) -> Self:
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
            if delta_datetime_timestamp(self.nbf, self.iat) <= -1:
                raise ValueError(
                    "'nbf' claim must be greater than or equal to 'iat' claim"
                )

        # check nbf < exp (token must be valid for some period)
        if self.nbf is not None and self.exp is not None:
            if delta_datetime_timestamp(self.nbf, self.exp) >= 0:
                raise ValueError("'nbf' claim must be less than 'exp' claim")

        # check iat <= now, modulo leeway
        if self.iat is not None and not settings.allow_future_iat:
            if delta_datetime_timestamp(self.iat, now) > leeway:
                raise ValueError("'iat' claim must not be in the future")

        # check nbf <= now, modulo leeway
        if operation == Operation.DECODE:
            if self.nbf is not None:
                if delta_datetime_timestamp(self.nbf, now) > leeway:
                    raise TokenNotYetValidError()

        # check exp > now, modulo leeway
        if self.exp is not None:
            if delta_datetime_timestamp(now, self.exp) >= leeway:
                raise TokenExpiredError()

        return self

    def with_issued_at(self) -> Self:
        """Return a new JWTClaims instance with the 'iat' claim set to current time."""

        # case iat AND exp were set
        iat = getattr(self, "iat", None)
        exp = getattr(self, "exp", None)
        now = self._get_now()
        if exp is not None and iat is not None:
            # preserve original delta between iat and exp
            delta = exp - iat
            return self.model_copy(update={"iat": now, "exp": now + delta})

        return self.model_copy(update={"iat": now})

    def with_expiration(
        self,
        *,
        minutes: float | None = None,
        hours: float | None = None,
        days: float | None = None,
    ) -> Self:
        """Return a new JWTClaims instance with the 'exp' claim set to current time plus the
        sum of the durations."""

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

        if self.iat is not None:
            return self.model_copy(update={"iat": now, "exp": exp_time})
        return self.model_copy(update={"exp": exp_time})


ModelT = TypeVar("ModelT", bound=JWTBaseModel)


# what a model must not hide from the checks
CHECKED_CLAIMS = ("exp", "nbf", "iat")
CHECKED_HEADERS = ("alg", "crit")

_checked_models: WeakSet[type[JWTBaseModel]] = WeakSet()


def check_model_reads_a_token(model: type[JWTBaseModel]) -> None:
    """Refuse a model with which a claim or a header would not be checked, without a sign.

    This is a mistake in the code of the caller, so a TypeError. To call after a
    validation: only then are the aliases known, for a model that pydantic completes late.
    """
    if model in _checked_models:
        return
    names_read = get_names_read(model)
    checked: tuple[str, ...] = ()
    if issubclass(model, JWTClaims):
        checked = CHECKED_CLAIMS
    elif issubclass(model, JOSEHeader):
        checked = CHECKED_HEADERS
    else:
        for name in CHECKED_CLAIMS:
            if any(name in names for names in names_read.values()):
                raise TypeError(
                    f"{model.__name__} has {name!r} but does not check it: it must "
                    "inherit from JWTClaims"
                )
    for name in checked:
        if name not in names_read.get(name, [name]):
            raise TypeError(
                f"{model.__name__} does not read {name!r} under its own name, so it would "
                f"not be checked: declare the field with alias={name!r}"
            )
    _checked_models.add(model)


def construct_unvalidated(
    model: type[JWTBaseModel], data: dict[str, Any]
) -> JWTBaseModel:
    """Make an instance from data that is not validated, whatever its names are.

    model_construct(**data) fails when a claim has the name of one of its arguments, and it
    would set a private attribute from a claim that has its name.
    """
    reserved = {name for name in data if name == "cls" or name.startswith("_")}
    instance = model.model_construct(
        **{name: value for name, value in data.items() if name not in reserved}
    )
    if instance.__pydantic_extra__ is not None:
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


class Validation:
    """How to validate claims or headers, when not with a model that is given."""

    class Flags(str, Enum):
        DEFAULT = "default"
        DISABLE = "disable"

    DEFAULT: Final = Flags.DEFAULT
    DISABLE: Final = Flags.DISABLE


ClaimsValidation = type[JWTBaseModel] | ValidationConfig[Any] | Validation.Flags
HeadersValidation = type[JOSEHeader] | Validation.Flags


def _choose_model(
    validation: object, default: type[ModelT], base: type[ModelT]
) -> type[ModelT] | None:
    if validation is Validation.DEFAULT:
        return default
    if validation is Validation.DISABLE:
        return None
    if isclass(validation) and issubclass(validation, base):
        return validation
    raise TypeError(
        "Validation must be Validation.DEFAULT, Validation.DISABLE, or a class inheriting "
        f"from {base.__name__}, not {show(validation)}"
    )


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
    return _choose_model(validation, default, JWTBaseModel), settings


def choose_headers_validation(
    validation: HeadersValidation, headers: object = None
) -> type[JOSEHeader] | None:
    """Get the model that validates headers, or None for no validation."""
    default = type(headers) if isinstance(headers, JOSEHeader) else JOSEHeader
    return _choose_model(validation, default, JOSEHeader)


def validate(
    data: JWTBaseModel | dict[str, Any],
    model: type[ModelT],
    operation: Operation,
    settings: TimeSettings = DEFAULT_TIME_SETTINGS,
) -> ModelT:
    """Validate claims or headers, and get them in a new instance of the model."""
    if isinstance(data, JWTBaseModel):
        # another model reads what the token would have
        data = (
            data._to_dict_to_validate() if model is type(data) else data._to_token_dict()
        )
    validated = model.model_validate(
        data, context={"operation": operation, TIME_SETTINGS_KEY: settings}
    )
    if operation == Operation.DECODE:
        check_model_reads_a_token(model)
    return validated


def write_json(data: JWTBaseModel | dict[str, Any]) -> str:
    """Write claims or headers as they are in a token. Any fault raises a ValueError."""
    return dump_json_object(data) if isinstance(data, dict) else data.to_json()
