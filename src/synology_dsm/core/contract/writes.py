"""Operator-enabled synthetic mutations. No credential, approval or host path arguments."""

from typing import Annotated, Literal

from pydantic import AwareDatetime, Field

from synology_dsm.core.contract import Model
from synology_dsm.core.contract.reads import FileEntry, Query, Remote, Resource, Transfer

Conflict = Literal["fail", "skip", "overwrite"]
Id = Annotated[str, Field(pattern="^[A-Z2-7]{26}$")]


class InlineSource(Model):
    kind: Literal["inline"]
    encoding: Literal["text", "base64"] = "text"
    content: str = Field(max_length=1398104, repr=False)


class Upload(Query):
    dest_dir: Remote
    name: str = Field(min_length=1, max_length=255)
    source: InlineSource
    conflict_policy: Conflict = "fail"
    create_parents: bool = False
    preserve_mtime: bool = True
    verify: Literal["md5", "size"] = "md5"


class Mkdir(Query):
    path: Remote
    parents: bool = False
    conflict_policy: Literal["fail", "skip"] = "fail"


class Relocate(Query):
    source: Remote
    destination: Remote
    conflict_policy: Conflict = "fail"
    wait_s: int = Field(30, ge=0, le=300)


class Delete(Query):
    paths: list[Remote] = Field(min_length=1, max_length=20)
    recursive: bool = False


class VMAction(Query):
    vm_id: str = Field(min_length=1, max_length=128)
    action: Literal["power_on", "shutdown", "power_off"]
    wait_s: int = Field(0, ge=0, le=300)
    host_id: str | None = None


class ContainerAction(Query):
    name: str = Field(min_length=1, max_length=128)
    action: Literal["start", "stop", "restart"]
    wait_s: int = Field(0, ge=0, le=120)


class Execute(Model):
    action_id: Id


class GetTask(Query):
    task_id: Id


class UploadResult(Transfer):
    direction: Literal["upload"] = "upload"
    outcome: Literal["created", "replaced", "skipped"]


class EntryResult(Model):
    entry: FileEntry
    outcome: Literal["created", "skipped", "replaced", "partial"]
    skipped_count: int | None = None


class Deleted(Model):
    deleted: list[str]
    errors: list[dict] = Field(default_factory=list)


class ActionResult(Model):
    resource: Resource
    action: str
    accepted: bool = True
    state_before: str
    state_after: str
    reached_target_state: bool = True
    waited_s: int = 0


class TaskRef(Model):
    task_id: Id
    kind: Literal["file.copy", "file.move"]
    state: Literal["succeeded"] = "succeeded"


class TaskResult(Model):
    task: TaskRef


class Task(Model):
    id: Id
    kind: str
    state: Literal["succeeded"] = "succeeded"
    progress_pct: int = 100
    started_at: AwareDatetime
    finished_at: AwareDatetime
    result: EntryResult
    error: None = None


WRITES = {
    "dsm.file.mkdir": (Mkdir, EntryResult, "Create a simulated directory under a writable root."),
    "dsm.file.upload": (
        Upload,
        UploadResult,
        "Stage inline synthetic data under a writable root. Replacement requires approval.",
    ),
    "dsm.file.copy": (
        Relocate,
        EntryResult | TaskResult,
        "Copy a synthetic entry into a writable root.",
    ),
    "dsm.file.move": (
        Relocate,
        EntryResult | TaskResult,
        "Move a synthetic entry between writable paths.",
    ),
    "dsm.file.delete": (Delete, Deleted, "Request approval to delete synthetic entries."),
    "dsm.vm.action": (VMAction, ActionResult, "Request approval for a simulated VM power change."),
    "dsm.container.action": (
        ContainerAction,
        ActionResult,
        "Request approval for a simulated container state change.",
    ),
    "dsm.action.execute": (
        Execute,
        UploadResult | EntryResult | Deleted | ActionResult | TaskResult,
        "Execute one approved sandbox action as its original caller.",
    ),
    "dsm.task.get": (GetTask, Task, "Read a simulated task belonging to this caller."),
}
