"""DuckDB materialized workspace (M4).

The workspace persists projected tshark output in DuckDB native storage. This
package owns the storage layout (:mod:`wireseq.workspace.schema`), the
column-name policy (:mod:`wireseq.workspace.naming`), the ftype -> column
type map (:mod:`wireseq.workspace.types`), the cache-key computation
(:mod:`wireseq.workspace.cachekey`), the streaming materialize pipeline
(:mod:`wireseq.workspace.materialize`), stream sessionization
(:mod:`wireseq.workspace.streams`), the analyst-annotation API
(:mod:`wireseq.workspace.annotations`), the cache-side query surface
(:mod:`wireseq.workspace.query`), cross-capture correlation and aliasing
(:mod:`wireseq.workspace.attach`), and the Parquet export
(:mod:`wireseq.workspace.export`); connection and lock ownership lives in
:mod:`wireseq.workspace.workspace`'s ``Workspace`` class (#28).

DuckDB is an optional dependency — install it with ``pip install
'wireseq[workspace]'``. The modules here are import-pure: they annotate
connections under ``typing.TYPE_CHECKING``, so importing this package never
imports duckdb and every module can be imported (and type-checked) without it.
duckdb is imported at runtime in exactly one place — the connect helper in
:mod:`wireseq.workspace.workspace`, and only when a connection is actually
opened.
"""

from wireseq.workspace.annotations import (
    ANNOTATION_SCOPES,
    AnnotationRecord,
    AnnotationScope,
    add_annotation,
    delete_orphan_annotations,
    list_annotations,
    remove_annotation,
    remove_annotations,
)
from wireseq.workspace.attach import (
    RESERVED_ALIASES,
    Attachment,
    apply_attachments,
    attach_database,
    attached_databases,
    detach_database,
    is_duplicate_database_error,
    validate_alias,
)
from wireseq.workspace.cachekey import (
    CACHE_KEY_VERSION,
    FINGERPRINT_VERSION,
    PROBE_BYTES,
    PcapFingerprint,
    fingerprint_pcap,
    make_cache_key,
)
from wireseq.workspace.errors import (
    ColumnNameCollisionError,
    FieldDeclarationMismatchError,
    FieldNotMaterializedError,
    MaterializationMismatchError,
    MissingStreamFieldsError,
    SchemaVersionError,
    WorkspaceAliasError,
    WorkspaceError,
    WorkspaceModeError,
)
from wireseq.workspace.export import EXPORTABLE_TABLES, TEXT_EXPORTED_TYPES, export_parquet
from wireseq.workspace.materialize import (
    MaterializeOutcome,
    MaterializeResult,
    TsharkRunner,
    detect_tshark_version,
    materialize_into,
)
from wireseq.workspace.naming import (
    SKELETON_ABBREVS,
    SKELETON_COLUMNS,
    column_name,
    find_collisions,
)
from wireseq.workspace.query import Query, Row
from wireseq.workspace.schema import (
    SCHEMA_VERSION,
    CacheKeyRecord,
    FieldRecord,
    add_field_column,
    check_compatible,
    create_schema,
    delete_cache_key,
    find_covering_cache_key,
    iter_ddl,
    qualify,
    read_cache_key,
    read_cache_keys,
    read_fields,
    read_schema_version,
    record_cache_key,
    register_fields,
)
from wireseq.workspace.streams import (
    REQUIRED_FIELDS,
    STREAM_PROTOCOLS,
    StreamsResult,
    build_streams,
)
from wireseq.workspace.types import (
    COLUMN_TYPES,
    ColumnSpec,
    ColumnType,
    column_spec,
    column_sql_type,
    from_db_timestamp,
    get_column_type,
    to_db_timestamp,
)
from wireseq.workspace.workspace import Workspace

__all__ = [
    "ANNOTATION_SCOPES",
    "CACHE_KEY_VERSION",
    "COLUMN_TYPES",
    "EXPORTABLE_TABLES",
    "FINGERPRINT_VERSION",
    "PROBE_BYTES",
    "REQUIRED_FIELDS",
    "RESERVED_ALIASES",
    "SCHEMA_VERSION",
    "SKELETON_ABBREVS",
    "SKELETON_COLUMNS",
    "STREAM_PROTOCOLS",
    "TEXT_EXPORTED_TYPES",
    "AnnotationRecord",
    "AnnotationScope",
    "Attachment",
    "CacheKeyRecord",
    "ColumnNameCollisionError",
    "ColumnSpec",
    "ColumnType",
    "FieldDeclarationMismatchError",
    "FieldNotMaterializedError",
    "FieldRecord",
    "MaterializationMismatchError",
    "MaterializeOutcome",
    "MaterializeResult",
    "MissingStreamFieldsError",
    "PcapFingerprint",
    "Query",
    "Row",
    "SchemaVersionError",
    "StreamsResult",
    "TsharkRunner",
    "Workspace",
    "WorkspaceAliasError",
    "WorkspaceError",
    "WorkspaceModeError",
    "add_annotation",
    "add_field_column",
    "apply_attachments",
    "attach_database",
    "attached_databases",
    "build_streams",
    "check_compatible",
    "column_name",
    "column_spec",
    "column_sql_type",
    "create_schema",
    "delete_cache_key",
    "delete_orphan_annotations",
    "detach_database",
    "detect_tshark_version",
    "export_parquet",
    "find_collisions",
    "find_covering_cache_key",
    "fingerprint_pcap",
    "from_db_timestamp",
    "get_column_type",
    "is_duplicate_database_error",
    "iter_ddl",
    "list_annotations",
    "make_cache_key",
    "materialize_into",
    "qualify",
    "read_cache_key",
    "read_cache_keys",
    "read_fields",
    "read_schema_version",
    "record_cache_key",
    "register_fields",
    "remove_annotation",
    "remove_annotations",
    "to_db_timestamp",
    "validate_alias",
]
