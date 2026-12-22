import math
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from enum import Enum
from inspect import isclass
from typing import Annotated, Any, Final, Generic, Literal, Self, TypeVar, overload
from weakref import WeakSet

from pydantic import (
    AliasChoices,
    BaseModel,
    BeforeValidator,
    Field,
    HttpUrl,
    PlainSerializer,
    PrivateAttr,
    UrlConstraints,
    ValidationInfo,
    field_validator,
    model_validator,
)
from pydantic.fields import FieldInfo

from superjwt.exceptions import (
    TokenExpiredError,
    TokenNotYetValidError,
)
from superjwt.shared import VALID_ALGORITHMS
from superjwt.utils import delta_datetime_timestamp, dump_json_object, trim_str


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

    def get_now(self) -> datetime:
        return datetime.now(UTC) if self.now is None else self.now


def check_leeway(leeway: float) -> None:
    """Refuse a leeway that would turn off the checks of time, or make them fail."""
    if isinstance(leeway, bool) or not isinstance(leeway, (int, float)):
        raise TypeError("Leeway must be a number of seconds")
    if not 0 <= leeway < math.inf:  # also False for NaN
        raise ValueError("Leeway must be a non-negative float, and not infinite")


def check_now(now: datetime | None) -> None:
    if now is not None and not isinstance(now, datetime):
        raise TypeError("Current time must be a datetime or None")


DEFAULT_TIME_SETTINGS = TimeSettings()
TIME_SETTINGS_KEY = "time_settings"  # in the context of a validation


def get_name_read(name: str, field: FieldInfo) -> str:
    """Get the name in a token that gives its value to a field."""
    alias = field.validation_alias or name
    if isinstance(alias, AliasChoices):
        alias = next(
            (choice for choice in alias.choices if isinstance(choice, str)), name
        )
    return alias if isinstance(alias, str) else name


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

    def revalidate(self, context: dict[str, Any] | None = None) -> None:
        """Re-validate the pydantic instance against its own model."""
        # not the instance itself: pydantic would look for the names of a token in it
        fields = type(self).model_fields
        values = {
            get_name_read(name, fields[name]) if name in fields else name: value
            for name, value in {**(self.model_extra or {}), **self.__dict__}.items()
        }
        self.model_validate(
            values,
            context={TIME_SETTINGS_KEY: self._get_time_settings(), **(context or {})},
        )

    # without the warnings of pydantic, which show the values

    def to_dict(self) -> dict[str, Any]:
        """Get the values by the names of the fields of the model."""
        return self.model_dump(exclude_none=True, warnings=False)

    def to_json(self) -> str:
        """Get the JSON text that encode() signs, with the names that a token has: the alias
        of a field, if it has one."""
        return self.model_dump_json(exclude_none=True, by_alias=True, warnings=False)

    def _to_token_dict(self) -> dict[str, Any]:
        """Get the values by the names that a token has."""
        return self.model_dump(exclude_none=True, by_alias=True, warnings=False)

    def spoof_time(self, set_now: datetime | None) -> None:
        """Spoof the current time for testing purposes. Set to None to disable spoofing."""
        check_now(set_now)
        self._superjwt_time_settings = replace(self._get_time_settings(), now=set_now)


class Operation(str, Enum):
    """Flags to indicate the operation type for validation context."""

    ENCODE = "encode"
    DECODE = "decode"


class HttpsUrl(HttpUrl):
    _constraints = UrlConstraints(max_length=2083, allowed_schemes=["https"])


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


def _shown(value: object) -> str:
    return repr(trim_str(value, 32)) if isinstance(value, str) else str(type(value))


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
            raise ValueError(f"{_shown(value)} is not a valid algorithm")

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
                    f"'crit' header must not list the standard header {_shown(el)}"
                )
            if el in extensions:
                if el == "b64":
                    raise ValueError("'crit' header lists 'b64', which is not supported")
                if extensions[el] is not None:
                    continue
            elif el in (self.model_extra or {}):
                raise ValueError(
                    f"'crit' header lists {_shown(el)}, which is not declared in "
                    f"{type(self).__name__}"
                )
            raise ValueError(f"'crit' header missing {_shown(el)}")

        return self

    def _get_extensions(self) -> dict[str, Any]:
        """Get the values of the headers that the model declares, by their name in a token."""
        by_name = any(
            self.model_config.get(key) for key in ("populate_by_name", "validate_by_name")
        )
        extensions = {}
        for name, field in type(self).model_fields.items():
            value = getattr(self, name) if name in self.model_fields_set else None
            alias = field.validation_alias
            if isinstance(alias, str):
                extensions[alias] = value
            if alias is None or by_name:
                extensions[name] = value
        return extensions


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


class JWTClaimsModel(JWTBaseModel):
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


class JWTClaims(JWTClaimsModel):
    """
    JWT standard claims as per RFC 7519.
    """

    @property
    def now(self) -> datetime:
        """Get the current time."""
        return self._get_now()

    def set_leeway(self, leeway_seconds: float) -> None:
        """Set the leeway (in seconds) for time-based claim validations."""
        check_leeway(leeway_seconds)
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
                raise ValueError("'nbf' claim must be less than or equal to 'exp' claim")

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
        minutes: int | None = None,
        hours: int | None = None,
        days: int | None = None,
    ) -> Self:
        """Return a new JWTClaims instance with the 'exp' claim set to current time plus the specified delta."""

        for delta in (minutes, hours, days):
            if delta is not None and not isinstance(delta, (int, float)):
                raise TypeError(
                    "Expiration minutes, hours, and days must be valid numbers"
                )
            if delta is not None and delta <= 0:
                raise ValueError(
                    "Expiration minutes, hours, and days must be positive numbers"
                )
        now = self._get_now()
        exp_time = now + timedelta(minutes=minutes or 0, hours=hours or 0, days=days or 0)

        # case iat was already set
        iat = getattr(self, "iat", None)
        if iat is not None:
            # rewrite iat value
            return self.model_copy(update={"iat": now, "exp": exp_time})

        return self.model_copy(update={"exp": exp_time})


ModelT = TypeVar("ModelT", bound=JWTBaseModel)


# what a model must not hide from the checks
CHECKED_CLAIMS = ("exp", "nbf", "iat")
CHECKED_HEADERS = ("alg", "crit")

_checked_models: WeakSet[type[JWTBaseModel]] = WeakSet()


def _get_all_names_read(name: str, model: type[JWTBaseModel]) -> set[str]:
    """Get all the names in a token that can give its value to a field."""
    alias = model.model_fields[name].validation_alias
    if alias is None:
        return {name}
    choices = alias.choices if isinstance(alias, AliasChoices) else [alias]
    names = {choice for choice in choices if isinstance(choice, str)}
    if any(model.model_config.get(k) for k in ("populate_by_name", "validate_by_name")):
        names.add(name)
    return names


def check_model_reads_a_token(model: type[JWTBaseModel]) -> None:
    """Refuse a model with which a claim or a header would not be checked, without a sign.

    This is a mistake in the code of the caller, so a TypeError. To call after a
    validation: only then are the aliases known, for a model that pydantic completes late.
    """
    if model in _checked_models:
        return
    checked: tuple[str, ...] = ()
    if issubclass(model, JWTClaims):
        checked = CHECKED_CLAIMS
    elif issubclass(model, JOSEHeader):
        checked = CHECKED_HEADERS
    else:
        for name in CHECKED_CLAIMS:
            if any(
                name in _get_all_names_read(field, model) for field in model.model_fields
            ):
                raise TypeError(
                    f"{model.__name__} has {name!r} but does not check it: it must "
                    "inherit from JWTClaims"
                )
    for name in checked:
        if name in model.model_fields and name not in _get_all_names_read(name, model):
            raise TypeError(
                f"{model.__name__} does not read {name!r} under its own name, so it would "
                f"not be checked: declare the field with alias={name!r}"
            )
    _checked_models.add(model)


def dump_to_validate_again(claims: JWTBaseModel) -> dict[str, Any]:
    """Get the values by the names that the model of these claims reads, which can be
    different from the ones that it writes."""
    data = claims._to_token_dict()
    for name, field in type(claims).model_fields.items():
        written, read = field.serialization_alias or name, get_name_read(name, field)
        if read != written and written in data:
            data[read] = data.pop(written)
    return data


def _has_infinite_number(value: Any) -> bool:
    if isinstance(value, float):
        return not math.isfinite(value)
    if isinstance(value, dict):
        return any(map(_has_infinite_number, value.values()))
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(map(_has_infinite_number, value))
    return False


def dump_claims_json(claims: JWTBaseModel) -> str:
    text = claims.to_json()
    # pydantic writes NaN and Infinity as null, which would change what the token says
    if "null" in text and _has_infinite_number(claims._to_token_dict()):
        raise ValueError("NaN and Infinity are not valid in JSON")
    return text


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
    """JWT validation configuration (immutable from library perspective).

    Without a model, the default one is used: JWTClaims for claims, JOSEHeader for headers.
    To check nothing but the signature, use Validation.DISABLE.
    """

    # for type checkers: decode() returns an instance of the model
    @overload
    def __init__(
        self: "ValidationConfig[JWTBaseModel]",
        *,
        enabled: Literal[False],
        model: type[JWTBaseModel] | None = None,
        forward_pydantic_model: bool = True,
        now: datetime | None = None,
        leeway: float | None = None,
        allow_future_iat: bool | None = None,
    ) -> None: ...

    @overload
    def __init__(
        self: "ValidationConfig[JWTClaims]",
        *,
        enabled: bool = True,
        model: None = None,
        forward_pydantic_model: bool = True,
        now: datetime | None = None,
        leeway: float | None = None,
        allow_future_iat: bool | None = None,
    ) -> None: ...

    @overload
    def __init__(
        self,
        *,
        enabled: bool = True,
        model: type[ModelT],
        forward_pydantic_model: bool = True,
        now: datetime | None = None,
        leeway: float | None = None,
        allow_future_iat: bool | None = None,
    ) -> None: ...

    def __init__(
        self,
        *,
        enabled: bool = True,
        model: type[Any] | None = None,
        forward_pydantic_model: bool = True,
        now: datetime | None = None,
        leeway: float | None = None,
        allow_future_iat: bool | None = None,
    ) -> None:
        if model is not None and not (isclass(model) and issubclass(model, JWTBaseModel)):
            raise TypeError(
                "Validation model must be a class inheriting from JWTBaseModel"
            )
        flags = {"enabled": enabled, "forward_pydantic_model": forward_pydantic_model}
        if allow_future_iat is not None:
            flags["allow_future_iat"] = allow_future_iat
        for name, flag in flags.items():
            if not isinstance(flag, bool):
                raise TypeError(f"{name} must be a bool")
        check_now(now)
        if leeway is not None:
            check_leeway(leeway)

        self.enabled = enabled
        self.model: type[JWTBaseModel] | None = model
        self.forward_pydantic_model = forward_pydantic_model
        self.now = now
        self.leeway = leeway
        self.allow_future_iat = allow_future_iat


class Validation:
    """Internal validation executor that performs the actual validation work."""

    # Validation flags
    class Flags(str, Enum):
        DEFAULT = "default"
        DISABLE = "disable"

    DEFAULT: Final = Flags.DEFAULT
    DISABLE: Final = Flags.DISABLE

    def __init__(
        self,
        enabled: bool,
        model: type[JWTBaseModel],
        now: datetime | None = None,
        leeway: float | None = None,
        allow_future_iat: bool | None = None,
    ):
        self.enabled = enabled
        self.model = model
        self.now = now
        self.leeway = leeway
        self.allow_future_iat = allow_future_iat

    def _get_context(self, operation: Operation | None) -> dict[str, Any]:
        """Get the context to give to pydantic, with the settings of the caller."""
        leeway, allow_future_iat = self.leeway, self.allow_future_iat
        settings = TimeSettings(
            now=self.now,
            leeway=DEFAULT_LEEWAY_SECONDS if leeway is None else leeway,
            allow_future_iat=DEFAULT_ALLOW_FUTURE_IAT
            if allow_future_iat is None
            else allow_future_iat,
        )
        if settings == DEFAULT_TIME_SETTINGS:
            settings = DEFAULT_TIME_SETTINGS  # models recognize it, which is faster
        return {"operation": operation, TIME_SETTINGS_KEY: settings}

    def run(
        self,
        data: JWTBaseModel | dict[str, Any],
        operation: Operation | None = None,
        dump_dict: bool = False,
        dump_json: bool = False,
    ) -> tuple[JWTBaseModel, dict[str, Any], str]:
        if not isinstance(data, (JWTBaseModel, dict)):
            raise TypeError("Wrong type during data preparation and validation")

        # case pydantic model
        if isinstance(data, JWTBaseModel):
            return self.validate_from_pydantic_instance(
                data, operation, dump_dict, dump_json
            )
        # case dict
        if isinstance(data, dict):
            return self.validate_from_dict(data, operation, dump_dict, dump_json)

    def validate_from_pydantic_instance(
        self,
        data_pydantic: JWTBaseModel,
        operation: Operation | None,
        dump_dict: bool = False,
        dump_json: bool = False,
    ) -> tuple[JWTBaseModel, dict[str, Any], str]:
        """Validate data when provided as a pydantic instance."""
        # Validation is disabled
        if self.enabled is False:
            return (
                data_pydantic,
                data_pydantic._to_token_dict(),
                dump_claims_json(data_pydantic) if dump_json else "{}",
            )

        # Validation is enabled. Another model reads what the token would have.
        data_dict = (
            dump_to_validate_again(data_pydantic)
            if self.model is type(data_pydantic)
            else data_pydantic._to_token_dict()
        )
        data_pydantic = self.model.model_validate(
            data_dict, context=self._get_context(operation)
        )
        return (
            data_pydantic,
            data_pydantic._to_token_dict() if dump_dict else {},
            dump_claims_json(data_pydantic) if dump_json else "{}",
        )

    def validate_from_dict(
        self,
        data: dict[str, Any],
        operation: Operation | None,
        dump_dict: bool = False,
        dump_json: bool = False,
    ) -> tuple[JWTBaseModel, dict[str, Any], str]:
        """Validate data when provided as a dict."""
        # Validation is disabled
        if self.enabled is False:
            return (
                construct_unvalidated(self.model, data),
                data,
                dump_json_object(data) if dump_json else "{}",
            )

        # Validation is enabled
        data_pydantic = self.model.model_validate(
            data, context=self._get_context(operation)
        )

        return (
            data_pydantic,
            data_pydantic._to_token_dict() if dump_dict else {},
            dump_claims_json(data_pydantic) if dump_json else "{}",
        )

    @classmethod
    def get(
        cls,
        data: JWTBaseModel | dict[str, Any],
        validation: "ClaimsValidation | HeadersValidation",
        default_validation: type[JWTBaseModel],
        fallback_model: type[JWTBaseModel] = JWTBaseModel,
        own_claims: JWTBaseModel | None = None,
    ) -> "Validation":
        """Get the validation to run on data.

        own_claims is a model of the caller which brings its internal config, when data is a
        dict that does not have any.
        """
        ##############################
        # case validation is DISABLED
        if (
            validation is cls.DISABLE
            or validation is None
            or (isinstance(validation, ValidationConfig) and validation.enabled is False)
        ):
            return cls(enabled=False, model=fallback_model)

        ##############################
        # case validation is ENABLED

        # Start with None values
        enabled = True
        model = default_validation
        forward_pydantic_model = True
        now = None
        leeway = None
        allow_future_iat = None

        # 1. case DEFAULT/AUTOMATIC behavior
        if validation is cls.DEFAULT:
            model = default_validation
            forward_pydantic_model = True

        # 2. case CUSTOM (ValidationConfig instance sent explicitly)
        elif isinstance(validation, ValidationConfig):
            enabled = validation.enabled
            model = validation.model or default_validation
            forward_pydantic_model = validation.forward_pydantic_model
            now = validation.now
            leeway = validation.leeway
            allow_future_iat = validation.allow_future_iat

        # 3 case CUSTOM (Pydantic model sent explicitly)
        #   --> we never forward the data pydantic model in the scenario where data is a pydantic instance
        elif isclass(validation) and issubclass(validation, JWTBaseModel):
            model = validation
            forward_pydantic_model = False

        else:
            raise TypeError("Wrong validation object type")

        # finalize internal config
        if isinstance(data, JWTBaseModel):
            own_claims = data
            if forward_pydantic_model is True:
                # forward data model type to validation model
                model = type(data)
        if own_claims is not None:
            # always forward internal config from data model if it's JWTClaims
            if isinstance(own_claims, JWTClaims) and issubclass(model, JWTClaims):
                settings = own_claims._get_time_settings()
                if now is None:
                    now = settings.now
                if leeway is None:
                    leeway = settings.leeway
                if allow_future_iat is None:
                    allow_future_iat = settings.allow_future_iat
        else:
            # set default values for unset internal config
            # --> data is a dict and carries no config
            if issubclass(model, JWTClaims):
                if leeway is None:
                    leeway = DEFAULT_LEEWAY_SECONDS
                if allow_future_iat is None:
                    allow_future_iat = DEFAULT_ALLOW_FUTURE_IAT

        return cls(
            enabled=enabled,
            model=model,
            now=now,
            leeway=leeway,
            allow_future_iat=allow_future_iat,
        )


ClaimsValidation = type[JWTBaseModel] | ValidationConfig[Any] | Validation.Flags | None
HeadersValidation = type[JOSEHeader] | ValidationConfig[Any] | Validation.Flags | None
