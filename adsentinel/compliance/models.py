from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Framework(StrEnum):
    CIS = "CIS Controls v8.1"
    NIST = "NIST SP 800-53 Rev. 5"
    ISO = "ISO/IEC 27001:2022"
    PCI = "PCI DSS v4.0.1"
    SOC2 = "SOC 2 Type II"
    MICROSOFT = "Microsoft Security Baselines"


class MappingRelationship(StrEnum):
    DIRECT = "direct"
    SUPPORTING = "supporting"


class ControlMapping(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )

    framework: Framework

    control_id: str = Field(
        min_length=1,
        max_length=100,
    )

    description: str = Field(
        min_length=1,
        max_length=1000,
    )

    relationship: MappingRelationship

    source: str = Field(
        min_length=1,
        max_length=500,
    )


class ComplianceCatalog(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )

    schema_version: Literal["1.0"] = "1.0"

    catalog_version: str = Field(
        min_length=1,
        max_length=50,
    )

    mappings: dict[str, list[ControlMapping]] = Field(
        default_factory=dict,
    )

    @model_validator(mode="after")
    def validate_mappings(self):
        for finding_id, references in self.mappings.items():
            if not finding_id.startswith("ADS-"):
                raise ValueError(
                    "Invalid ADSentinel control identifier."
                )

            identifiers = [
                (reference.framework, reference.control_id)
                for reference in references
            ]

            if len(identifiers) != len(set(identifiers)):
                raise ValueError(
                    f"Duplicate compliance reference: {finding_id}"
                )

        return self
