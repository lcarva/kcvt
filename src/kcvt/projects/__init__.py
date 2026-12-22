"""The project registry: one adapter per tracked project.

``PROJECTS`` fixes the dashboard order (kernel first, then the newer
additions); ``REGISTRY`` maps ids for the ``--project`` flag.  Adding a
project means adding a package under ``projects/`` with a Project
subclass and registering it here - nothing else changes.
"""

from __future__ import annotations

from .curl.project import CurlProject
from .kernel.project import KernelProject
from .kubernetes.project import KubernetesProject

KERNEL = KernelProject()
KUBERNETES = KubernetesProject()
CURL = CurlProject()

PROJECTS: tuple = (KERNEL, KUBERNETES, CURL)
REGISTRY: dict = {p.id: p for p in PROJECTS}
