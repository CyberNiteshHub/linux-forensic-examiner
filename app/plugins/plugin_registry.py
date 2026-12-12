"""Plugin-ready forensic module registry."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, List


@dataclass
class ModuleDescriptor:
    module_id: str
    title: str
    category: str
    description: str
    widget_factory: Callable[..., object]
    required_tools: list[str] = field(default_factory=list)
    requires_case: bool = True


class PluginRegistry:
    """Central registry allowing forensic modules and future plugins to register cleanly."""

    def __init__(self) -> None:
        self._modules: list[ModuleDescriptor] = []

    def register(self, descriptor: ModuleDescriptor) -> None:
        self._modules.append(descriptor)

    def all_modules(self) -> List[ModuleDescriptor]:
        return list(self._modules)

    def by_category(self) -> dict[str, list[ModuleDescriptor]]:
        grouped: dict[str, list[ModuleDescriptor]] = {}
        for mod in self._modules:
            grouped.setdefault(mod.category, []).append(mod)
        return grouped
