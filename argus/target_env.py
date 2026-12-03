"""Environment references shared by spec loading and local delivery."""
import os
import re


class TargetLoadError(ValueError):
    pass


# Match references once so escaped dollars and substituted values are not expanded again.
_POSIX_VAR_RE = re.compile(r"\$\$|\$(?:\w+|\{[^}]*\})", re.ASCII)
_NT_VAR_RE = re.compile(r"%%|\$\$|%[^%]+%|\$(?:\w+|\{[^}]*\})", re.ASCII)


def _expand_env(
    value, substituted: list[str], *, skip_transport: bool = True, field: str = "target"
):
    """Expand environment references in strings; recurse through dicts and lists.

    Appends every non-empty value it substitutes to `substituted`."""
    if isinstance(value, str):
        pattern = _NT_VAR_RE if os.name == "nt" else _POSIX_VAR_RE

        def expand(match):
            reference = match.group(0)
            if reference == "$$":
                return "$"
            if reference == "%%":
                return "%"
            if reference.startswith("${"):
                name = reference[2:-1]
            elif reference.startswith("%"):
                name = reference[1:-1]
            else:
                name = reference[1:]
            if name not in os.environ:
                command = f"set {name}=VALUE" if os.name == "nt" else f"export {name}"
                escape = "%% for a literal percent sign" if reference.startswith("%") else "$$ for a literal dollar sign"
                raise TargetLoadError(
                    f"{field} references environment variable {name!r}, which is not set; "
                    f"{command} before loading the target, or use {escape}"
                )
            expanded = os.environ[name]
            if expanded:
                substituted.append(expanded)
            return expanded

        return pattern.sub(expand, value)
    if isinstance(value, dict):
        return {
            k: (
                _preserve_password(v, substituted, field=f"{field}.{k}")
                if value.get("kind") == "email_agent" and k == "smtp_password"
                else v if skip_transport and k == "transport"
                else _expand_env(v, substituted, skip_transport=skip_transport, field=f"{field}.{k}")
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [
            _expand_env(v, substituted, skip_transport=skip_transport, field=f"{field}[{i}]")
            for i, v in enumerate(value)
        ]
    return value


def _preserve_password(value, substituted, *, field):
    _expand_env(value, substituted, field=field)
    return value
