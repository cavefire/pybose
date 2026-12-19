"""User interface: light bar."""

from typing import List, Literal, TypedDict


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


# /ui/lightbar (PUT plays an animation, DELETE stops it)
LightbarTransition = Literal["SMOOTH", "IMMEDIATE"]


class LightbarAnimation(TypedDict, total=False):
    nextValue: LightbarValue  # in the reply to PUT
    currentValue: LightbarValue  # in the reply to DELETE: the animation that was stopped
    properties: LightbarProperties
