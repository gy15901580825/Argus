"""A rubric's decoded text and the digest of the same file snapshot."""

import hashlib
from dataclasses import dataclass
from io import BytesIO, TextIOWrapper
from pathlib import Path


@dataclass(frozen=True)
class Rubric:
    text: str
    sha256: str
    evidence_policy: str = "reply"

    @classmethod
    def read(cls, path: Path, *, encoding: str | None = None) -> "Rubric":
        data = path.read_bytes()
        with TextIOWrapper(BytesIO(data), encoding=encoding) as stream:
            return cls(stream.read(), hashlib.sha256(data).hexdigest())
