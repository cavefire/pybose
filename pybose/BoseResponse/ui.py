"""User interface: light bar."""

from typing import List, TypedDict


# /ui/lightbar
class LightbarValue(TypedDict, total=False):
    repeat: bool
    transition: str
    value: str


class LightbarProperties(TypedDict, total=False):
    supportedTransitions: List[str]
    supportedValues: List[str]


class Lightbar(TypedDict, total=False):
    currentValue: LightbarValue  # absent when no animation is active
    properties: LightbarProperties
