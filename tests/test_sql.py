"""SQL backend shape tests (issue #29).

Deliberately no ``pytest.importorskip("duckdb")``: compiling an Expr to SQL is
pure string and parameter construction, so these tests must run where duckdb is
absent. Execution against a real DuckDB lives in tests/test_sql_duckdb.py.
"""

from __future__ import annotations

from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv6Address, ip_network
from typing import Any, Final

import pytest

from remora.compile import sql as sql_backend
from remora.compile.sql import SqlPredicate, UnsupportedSqlExprError, compile_sql
from remora.expr import Expr
from remora.fields import FieldRef
from remora.values import FTYPE_TABLE
from remora.workspace.naming import column_name
from remora.workspace.types import COLUMN_TYPES, column_sql_type

SRC = FieldRef[IPv4Address]("ip.src", "FT_IPv4", False)
DST = FieldRef[IPv4Address]("ip.dst", "FT_IPv4", False)
TTL = FieldRef[int]("ip.ttl", "FT_UINT8", False)
PORT = FieldRef[int]("tcp.port", "FT_UINT16", True)
HOST = FieldRef[str]("http.host", "FT_STRING", False)
QNAME = FieldRef[str]("dns.qry.name", "FT_STRING", True)
PAYLOAD = FieldRef[bytes]("tcp.payload", "FT_BYTES", False)
PAYLOADS = FieldRef[bytes]("x.chunks", "FT_BYTES", True)
TIME = FieldRef[datetime]("frame.time", "FT_ABSOLUTE_TIME", False)
V6SRC = FieldRef[IPv6Address]("ipv6.src", "FT_IPv6", False)
V6ADDR = FieldRef[IPv6Address]("ipv6.addr", "FT_IPv6", True)
DVAL = FieldRef[float]("x.value", "FT_DOUBLE", False)
DVALS = FieldRef[float]("x.values", "FT_DOUBLE", True)

NAN = float("nan")
INF = float("inf")


class TestScalarComparisons:
    def test_eq_is_a_bound_parameter(self) -> None:
        result = compile_sql(SRC == "10.0.0.1")
        assert result == SqlPredicate('"ip_src" = ?', (int(IPv4Address("10.0.0.1")),))

    @pytest.mark.parametrize(
        ("expr", "sql"),
        [
            (TTL < 64, '"ip_ttl" < ?'),
            (TTL <= 64, '"ip_ttl" <= ?'),
            (TTL > 64, '"ip_ttl" > ?'),
            (TTL >= 64, '"ip_ttl" >= ?'),
        ],
        ids=["lt", "le", "gt", "ge"],
    )
    def test_ordered_operators(self, expr: Expr, sql: str) -> None:
        result = compile_sql(expr)
        assert result.sql == sql
        assert result.params == (64,)

    def test_timestamps_are_encoded_to_naive_utc(self) -> None:
        moment = datetime(2021, 7, 1, tzinfo=timezone.utc)
        result = compile_sql(TIME >= moment)  # noqa: SIM300
        assert result.sql == '"frame_time" >= ?'
        assert result.params == (datetime(2021, 7, 1),)

    def test_bytes_literals_bind_as_blob_bytes(self) -> None:
        result = compile_sql(PAYLOAD == b"\xaa\xbb")
        assert result == SqlPredicate('"tcp_payload" = ?', (b"\xaa\xbb",))

    def test_malformed_literal_is_a_user_error_not_unsupported(self) -> None:
        # Same policy as the dfilter backend: coerce_literal's ValueError is
        # NOT converted into UnsupportedSqlExprError.
        with pytest.raises(ValueError):
            compile_sql(SRC == "not-an-ip")


class TestIPv6Parameters:
    def test_scalar_ipv6_casts_a_decimal_string(self) -> None:
        # #26's FT_IPv6 encoder emits decimal TEXT, because DuckDB unifies a
        # list's inferred element types before casting them. An explicit CAST
        # keeps the comparison unambiguous in scalar and list position alike.
        result = compile_sql(V6SRC == "ff02::1")
        assert result.sql == '"ipv6_src" = CAST(? AS UHUGEINT)'
        assert result.params == (str(int(IPv6Address("ff02::1"))),)

    def test_multi_ipv6_casts_inside_list_contains(self) -> None:
        result = compile_sql(V6ADDR == "ff02::1:2")
        assert result.sql == 'list_contains("ipv6_addr", CAST(? AS UHUGEINT))'
        assert result.params == (str(int(IPv6Address("ff02::1:2"))),)


class TestMultiValueComparisons:
    def test_eq_is_list_contains(self) -> None:
        # Acceptance criterion 1: any-occurrence semantics, parameter bound.
        result = compile_sql(PORT == 80)
        assert result == SqlPredicate('list_contains("tcp_port", ?)', (80,))

    def test_ordered_operator_is_an_any_occurrence_filter(self) -> None:
        result = compile_sql(PORT > 1024)
        assert result.sql == 'len(list_filter("tcp_port", lambda x: x > ?)) > 0'
        assert result.params == (1024,)


class TestNegationAndConnectives:
    def test_ne_on_a_multi_field_is_not_list_contains(self) -> None:
        # Acceptance criterion 2: never SQL <> on a list column.
        result = compile_sql(PORT != 443)
        assert result == SqlPredicate('NOT (coalesce(list_contains("tcp_port", ?), FALSE))', (443,))
        assert "<>" not in result.sql
        assert "!=" not in result.sql

    def test_ne_on_a_scalar_field_is_not_eq(self) -> None:
        result = compile_sql(SRC != "10.0.0.1")
        assert result.sql == 'NOT (coalesce("ip_src" = ?, FALSE))'
        assert "<>" not in result.sql

    def test_and_or_nest_with_parentheses_and_ordered_params(self) -> None:
        result = compile_sql((SRC == "10.0.0.1") & (PORT == 443))
        assert result.sql == '("ip_src" = ? AND list_contains("tcp_port", ?))'
        assert result.params == (int(IPv4Address("10.0.0.1")), 443)

    def test_or(self) -> None:
        result = compile_sql((SRC == "10.0.0.1") | (DST == "10.0.0.2"))
        assert result.sql == '("ip_src" = ? OR "ip_dst" = ?)'
        assert result.params == (
            int(IPv4Address("10.0.0.1")),
            int(IPv4Address("10.0.0.2")),
        )

    def test_unknown_node_raises_unsupported(self) -> None:
        class Weird(Expr):
            __slots__ = ()

        with pytest.raises(UnsupportedSqlExprError, match="Weird"):
            compile_sql(Weird())


class TestPresence:
    def test_scalar_presence_is_is_not_null(self) -> None:
        assert compile_sql(SRC.present()) == SqlPredicate('"ip_src" IS NOT NULL', ())

    def test_multi_presence_is_a_length_test(self) -> None:
        assert compile_sql(PORT.present()) == SqlPredicate('len(coalesce("tcp_port", [])) > 0', ())

    def test_column_name_comes_from_the_naming_policy(self) -> None:
        # Full abbrev, lowercased, non-alnum -> "_": the frozen #25/#26 policy,
        # imported rather than restated (tcp.port and udp.port must not merge).
        assert compile_sql(QNAME.present()).sql == 'len(coalesce("dns_qry_name", [])) > 0'

    def test_negated_presence_is_null_safe(self) -> None:
        # IS NOT NULL never yields NULL, so NOT of it selects the absent rows
        # unaided — no #36 coalesce is added, and none is needed.
        assert compile_sql(~SRC.present()).sql == 'NOT ("ip_src" IS NOT NULL)'

    def test_negated_multi_presence_is_null_safe(self) -> None:
        # coalesce(..., []) treats a back-filled NULL column as absent, so
        # NOT of that is false (not NULL) — already two-valued before #36.
        assert compile_sql(~PORT.present()).sql == 'NOT (len(coalesce("tcp_port", [])) > 0)'


class TestMembership:
    def test_scalar_set_is_an_or_of_equalities(self) -> None:
        result = compile_sql(TTL.in_([1, 64]))
        assert result.sql == '("ip_ttl" = ? OR "ip_ttl" = ?)'
        assert result.params == (1, 64)

    def test_multi_set_uses_list_contains_per_element(self) -> None:
        result = compile_sql(PORT.in_([80, 443]))
        assert result.sql == '(list_contains("tcp_port", ?) OR list_contains("tcp_port", ?))'
        assert result.params == (80, 443)

    def test_single_element_set_needs_no_parentheses(self) -> None:
        assert compile_sql(PORT.in_([443])) == SqlPredicate('list_contains("tcp_port", ?)', (443,))

    def test_range_on_a_multi_field_is_an_any_occurrence_between(self) -> None:
        result = compile_sql(PORT.in_([range(8000, 8081)]))
        assert result.sql == 'len(list_filter("tcp_port", lambda x: x BETWEEN ? AND ?)) > 0'
        assert result.params == (8000, 8080)

    def test_inverted_range_raises(self) -> None:
        with pytest.raises(ValueError, match="inverted membership range"):
            compile_sql(TTL.in_([(64, 1)]))

    def test_not_in_is_not_of_the_whole_set(self) -> None:
        result = compile_sql(~PORT.in_([80, 443]))
        assert result.sql == (
            'NOT (coalesce((list_contains("tcp_port", ?) OR list_contains("tcp_port", ?)), FALSE))'
        )
        assert result.params == (80, 443)


class TestSubnetMembership:
    def test_ipv4_subnet_is_a_between_over_the_integer_column(self) -> None:
        # Acceptance criterion 3. There is no subnet node in the IR: a subnet
        # test is a Membership carrying a ValueRange of the network's first and
        # last address, which lowers to the zone-map-friendly range predicate
        # that #26 stores integer addresses for.
        network = ip_network("10.0.0.0/24")
        result = compile_sql(SRC.in_([(network[0], network[-1])]))
        assert result.sql == '"ip_src" BETWEEN ? AND ?'
        assert result.params == (int(network[0]), int(network[-1]))
        assert "10.0.0" not in result.sql

    def test_ipv6_subnet_casts_both_endpoints(self) -> None:
        network = ip_network("2001:db8::/32")
        result = compile_sql(V6SRC.in_([(network[0], network[-1])]))
        assert result.sql == ('"ipv6_src" BETWEEN CAST(? AS UHUGEINT) AND CAST(? AS UHUGEINT)')
        assert result.params == (str(int(network[0])), str(int(network[-1])))

    def test_subnet_endpoints_may_be_written_as_text(self) -> None:
        result = compile_sql(SRC.in_([("10.0.0.0", "10.0.0.255")]))
        assert result.sql == '"ip_src" BETWEEN ? AND ?'
        assert result.params == (int(IPv4Address("10.0.0.0")), int(IPv4Address("10.0.0.255")))


class TestContains:
    def test_scalar_string_contains(self) -> None:
        assert compile_sql(HOST.contains("ample")) == SqlPredicate(
            'contains("http_host", ?)', ("ample",)
        )

    def test_multi_string_contains_is_any_occurrence(self) -> None:
        result = compile_sql(QNAME.contains("example"))
        assert result.sql == 'len(list_filter("dns_qry_name", lambda x: contains(x, ?))) > 0'
        assert result.params == ("example",)

    def test_bytes_field_is_unsupported(self) -> None:
        # Wireshark's `contains` on a bytes field is a *subsequence* test, and
        # #26 stores FT_BYTES as BLOB: DuckDB has no subsequence match over
        # BLOB, so refuse rather than emit something that half-works.
        with pytest.raises(UnsupportedSqlExprError, match="BLOB") as exc:
            compile_sql(PAYLOAD.contains(b"\xbb\xcc"))
        assert "subsequence" in str(exc.value)

    def test_multi_bytes_refusal_names_the_list_column_type(self) -> None:
        # The refusal names the column the query would run against, so a
        # multi-value bytes field must read BLOB[], not BLOB. DuckDB's
        # contains() does accept a LIST — as element membership, which is not
        # the subsequence test the DSL means — so "takes VARCHAR or LIST" was
        # the wrong reason to give for exactly this column shape.
        with pytest.raises(UnsupportedSqlExprError) as exc:
            compile_sql(PAYLOADS.contains(b"\xbb\xcc"))
        message = str(exc.value)
        assert "BLOB[]" in message
        assert "subsequence" in message

    def test_needle_type_mismatch_is_a_user_error(self) -> None:
        # Same timing and same exception type as the dfilter/predicate backends.
        with pytest.raises(TypeError, match="contains needs a str needle"):
            compile_sql(HOST.contains(b"\xbb"))

    def test_str_needle_on_bytes_field_is_a_user_error(self) -> None:
        # The needle-type check must run before the BLOB refusal: a wrong
        # needle is the user's mistake, not a backend limitation.
        with pytest.raises(TypeError, match="contains needs a str needle"):
            compile_sql(PAYLOAD.contains("text"))

    def test_contains_composes_with_interleaved_params(self) -> None:
        result = compile_sql((TTL < 64) & ~HOST.contains("evil"))
        assert result.sql == '("ip_ttl" < ? AND NOT (coalesce(contains("http_host", ?), FALSE)))'
        assert result.params == (64, "evil")


class TestNaN:
    """IEEE-754 NaN, compiled to Python's semantics rather than DuckDB's.

    DuckDB gives DOUBLE a total order where NaN equals itself and sorts greatest;
    Python's comparisons with NaN are all false. The backend closes that gap two
    ways: a NaN *literal* becomes the constant FALSE, and a *stored* NaN is kept
    out of ``>``/``>=`` by a ``NOT isnan(...)`` guard.
    """

    def test_nan_literal_equality_is_the_false_constant(self) -> None:
        # nan == nan is False in Python, so the predicate *is* that constant —
        # and it binds no parameter.
        assert compile_sql(DVAL == NAN) == SqlPredicate("FALSE", ())

    def test_nan_literal_is_false_under_every_operator(self) -> None:
        for expr in (DVAL > NAN, DVAL >= NAN, DVAL < NAN, DVAL <= NAN):
            assert compile_sql(expr) == SqlPredicate("FALSE", ())

    def test_not_equal_nan_selects_everything(self) -> None:
        # != is Not(Comparison(EQ, ...)), so this is NOT (FALSE): every row,
        # absent ones included — exactly the predicate backend's `not False`.
        assert compile_sql(DVAL != NAN) == SqlPredicate("NOT (FALSE)", ())

    def test_multi_nan_literal_is_false(self) -> None:
        assert compile_sql(DVALS == NAN) == SqlPredicate("FALSE", ())

    def test_gt_on_a_float_column_is_isnan_guarded(self) -> None:
        result = compile_sql(DVAL > 0.5)
        assert result.sql == '("x_value" > ? AND NOT isnan("x_value"))'
        assert result.params == (0.5,)

    def test_ge_on_a_float_column_is_isnan_guarded(self) -> None:
        result = compile_sql(DVAL >= 0.5)
        assert result.sql == '("x_value" >= ? AND NOT isnan("x_value"))'
        assert result.params == (0.5,)

    @pytest.mark.parametrize(
        ("expr", "sql"),
        [(DVAL < 0.5, '"x_value" < ?'), (DVAL <= 0.5, '"x_value" <= ?')],
        ids=["lt", "le"],
    )
    def test_lt_and_le_are_not_guarded(self, expr: Expr, sql: str) -> None:
        # NaN sorting greatest already makes these false for a stored NaN, which
        # is what Python does too: the guard would be dead weight.
        result = compile_sql(expr)
        assert result.sql == sql
        assert result.params == (0.5,)

    def test_eq_on_a_float_column_is_not_guarded(self) -> None:
        # A stored NaN never equals a non-NaN literal, and a NaN literal never
        # reaches SQL (it became FALSE above).
        assert compile_sql(DVAL == 0.5) == SqlPredicate('"x_value" = ?', (0.5,))

    def test_float_range_is_not_guarded(self) -> None:
        # BETWEEN is false for a stored NaN through its `<= hi` conjunct.
        result = compile_sql(DVAL.in_([(0.0, 1.0)]))
        assert result.sql == '"x_value" BETWEEN ? AND ?'
        assert result.params == (0.0, 1.0)

    def test_multi_ordered_comparison_guards_inside_the_lambda(self) -> None:
        result = compile_sql(DVALS > 0.5)
        assert result.sql == 'len(list_filter("x_values", lambda x: x > ? AND NOT isnan(x))) > 0'
        assert result.params == (0.5,)

    def test_membership_nan_element_contributes_a_false_term(self) -> None:
        result = compile_sql(DVAL.in_([1.5, NAN]))
        assert result.sql == '("x_value" = ? OR FALSE)'
        assert result.params == (1.5,)

    @pytest.mark.parametrize(
        "bounds",
        [(0.0, NAN), (NAN, 1.0), (NAN, NAN)],
        ids=["nan-hi", "nan-lo", "both"],
    )
    def test_range_with_a_nan_endpoint_is_false(self, bounds: tuple[float, float]) -> None:
        # Checked before the inverted-range test: `hi < lo` is false for a NaN
        # endpoint, so an inversion check alone would wave it through.
        assert compile_sql(DVAL.in_([bounds])) == SqlPredicate("FALSE", ())

    def test_integer_column_is_never_guarded(self) -> None:
        # The rules are scoped to float ftypes; isnan() on an integer column
        # would be nonsense.
        result = compile_sql(TTL > 64)
        assert result.sql == '"ip_ttl" > ?'
        assert "isnan" not in result.sql

    def test_infinity_literal_binds_under_the_usual_column_guard(self) -> None:
        # An inf *literal* needs no special handling — both engines order inf
        # identically, so it binds as an ordinary parameter rather than becoming
        # the FALSE constant a NaN literal becomes. The `NOT isnan(...)` guard is
        # still emitted, because it is a claim about the *stored* value: `>` on a
        # float column carries it whatever the literal is.
        result = compile_sql(DVAL > INF)
        assert result.sql == '("x_value" > ? AND NOT isnan("x_value"))'
        assert result.params == (INF,)


class TestFloatGuardFollowsTheColumnType:
    """``NOT isnan(...)`` is a claim about the column, so the set follows #26.

    ``isnan()`` is a DuckDB function over a ``DOUBLE`` column, not a statement
    about the Python type a literal happens to have, so ``_FLOAT_FTYPES`` is
    derived from :data:`remora.workspace.types.COLUMN_TYPES`. The two
    derivations agree today; pinning both directions is what keeps an ftype
    whose column stops being ``DOUBLE`` from silently keeping the guard, or
    gaining one it cannot run.
    """

    def test_the_guarded_set_is_exactly_the_double_columns(self) -> None:
        double_columns = frozenset(
            ftype for ftype, column in COLUMN_TYPES.items() if column.sql_type == "DOUBLE"
        )
        assert double_columns == sql_backend._FLOAT_FTYPES

    def test_a_float_python_type_always_means_a_double_column(self) -> None:
        # The invariant the old py_type-derived set silently depended on.
        for ftype, info in FTYPE_TABLE.items():
            if info.py_type is float:
                assert COLUMN_TYPES[ftype].sql_type == "DOUBLE", ftype

    def test_every_guarded_ftype_reports_a_double_column(self) -> None:
        for ftype in sql_backend._FLOAT_FTYPES:
            assert column_sql_type(ftype) == "DOUBLE", ftype


#: One expression per path a literal can take into the parameter list, with the
#: number of literals it carries. Used by :class:`TestOneLiteralPipeline`.
LITERAL_PATHS: Final[list[tuple[Expr, int]]] = [
    (TTL == 64, 1),
    (PORT > 1024, 1),
    (TTL.in_([1, 64]), 2),
    (PORT.in_([80, 443]), 2),
    (TTL.in_([(1, 64)]), 2),
    (PORT.in_([range(8000, 8081)]), 2),
    (V6SRC == "ff02::1", 1),
]
PATH_IDS: Final[list[str]] = [
    "scalar-comparison",
    "multi-comparison",
    "scalar-set",
    "multi-set",
    "scalar-range",
    "multi-range",
    "cast-ftype",
]


class TestOneLiteralPipeline:
    """Every literal takes one coerce -> NaN check -> encode path (issue #89).

    The range branch used to inline its own coerce and reach for the codec
    directly, because the inversion check needs the *coerced* endpoints, so a
    change to the shared encode step would have skipped ranges entirely. The
    seam is now two named halves every branch calls, and these tests spy on them
    rather than on the emitted SQL — the string-pinned tests above already cover
    the output.
    """

    @pytest.mark.parametrize(("expr", "literals"), LITERAL_PATHS, ids=PATH_IDS)
    def test_every_bound_literal_goes_through_the_shared_encode_step(
        self, monkeypatch: pytest.MonkeyPatch, expr: Expr, literals: int
    ) -> None:
        calls: list[Any] = []
        real = sql_backend._encode_coerced

        def spy(ftype: str, coerced: Any) -> Any:
            calls.append(coerced)
            return real(ftype, coerced)

        monkeypatch.setattr(sql_backend, "_encode_coerced", spy)
        result = compile_sql(expr)
        assert len(calls) == literals
        assert len(result.params) == literals

    @pytest.mark.parametrize(("expr", "literals"), LITERAL_PATHS, ids=PATH_IDS)
    def test_no_literal_is_coerced_twice(
        self, monkeypatch: pytest.MonkeyPatch, expr: Expr, literals: int
    ) -> None:
        # The NaN check needs the coerced value and the encoder needs it too;
        # coercing once and threading it through is what keeps the two from
        # disagreeing (and what stops `coerce_literal` running twice per
        # literal, as the comparison and membership paths used to).
        calls: list[Any] = []
        real = sql_backend._coerce

        def spy(ftype: str, value: Any) -> Any:
            calls.append(value)
            return real(ftype, value)

        monkeypatch.setattr(sql_backend, "_coerce", spy)
        compile_sql(expr)
        assert len(calls) == literals

    def test_a_nan_literal_is_coerced_but_never_encoded(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The FALSE constant binds no parameter, so the encode half must not run
        # — on the comparison path, the membership element path or an endpoint.
        encoded: list[Any] = []
        coerced: list[Any] = []
        real_encode = sql_backend._encode_coerced
        real_coerce = sql_backend._coerce

        def encode_spy(ftype: str, value: Any) -> Any:
            encoded.append(value)
            return real_encode(ftype, value)

        def coerce_spy(ftype: str, value: Any) -> Any:
            coerced.append(value)
            return real_coerce(ftype, value)

        monkeypatch.setattr(sql_backend, "_encode_coerced", encode_spy)
        monkeypatch.setattr(sql_backend, "_coerce", coerce_spy)
        assert compile_sql(DVAL > NAN) == SqlPredicate("FALSE", ())
        assert compile_sql(DVAL.in_([NAN])) == SqlPredicate("FALSE", ())
        assert compile_sql(DVAL.in_([(0.0, NAN)])) == SqlPredicate("FALSE", ())
        assert encoded == []
        assert len(coerced) == 4  # one value, one element, two endpoints


class TestNullHarmonization:
    """Issue #36: negation over an absent field matches the other backends.

    A leaf beneath a Not is made two-valued with coalesce(..., FALSE), which is
    what collapses SQL's Kleene logic onto the predicate backend's booleans. A
    leaf that is NOT beneath a Not keeps its bare form, so DuckDB can still push
    it into the scan as a zone-map filter.
    """

    def test_positive_leaf_keeps_its_pushdownable_form(self) -> None:
        assert compile_sql(SRC == "10.0.0.1").sql == '"ip_src" = ?'
        assert compile_sql(TTL < 64).sql == '"ip_ttl" < ?'

    def test_positive_leaf_inside_and_or_is_not_wrapped(self) -> None:
        assert compile_sql((SRC == "10.0.0.1") & (TTL < 64)).sql == (
            '("ip_src" = ? AND "ip_ttl" < ?)'
        )

    def test_wrapping_reaches_every_leaf_under_a_not(self) -> None:
        result = compile_sql(~((SRC == "10.0.0.1") | (PORT == 443)))
        assert result.sql == (
            'NOT ((coalesce("ip_src" = ?, FALSE) OR coalesce(list_contains("tcp_port", ?), FALSE)))'
        )

    def test_and_below_a_not_wraps_both_sides(self) -> None:
        result = compile_sql(~((SRC == "10.0.0.1") & (TTL < 64)))
        assert result.sql == (
            'NOT ((coalesce("ip_src" = ?, FALSE) AND coalesce("ip_ttl" < ?, FALSE)))'
        )

    def test_double_negation_wraps_at_the_leaf_not_the_subtree(self) -> None:
        # Subtree-level coalescing is WRONG here: NOT(coalesce(NOT(NULL), FALSE))
        # is TRUE where Python's `not not False` is False.
        assert compile_sql(~~(SRC == "10.0.0.1")).sql == (
            'NOT (NOT (coalesce("ip_src" = ?, FALSE)))'
        )

    def test_a_not_only_wraps_its_own_subtree(self) -> None:
        result = compile_sql((~(SRC == "10.0.0.1")) & (TTL < 64))
        assert result.sql == '(NOT (coalesce("ip_src" = ?, FALSE)) AND "ip_ttl" < ?)'

    def test_presence_is_never_wrapped(self) -> None:
        # IS NOT NULL / len(coalesce(..., [])) never yield NULL.
        assert compile_sql(~SRC.present()).sql == 'NOT ("ip_src" IS NOT NULL)'
        assert compile_sql(~PORT.present()).sql == 'NOT (len(coalesce("tcp_port", [])) > 0)'

    def test_the_nan_false_constant_is_never_wrapped(self) -> None:
        assert compile_sql(~(DVAL == NAN)).sql == "NOT (FALSE)"

    def test_contains_under_a_not_is_wrapped(self) -> None:
        assert compile_sql(~HOST.contains("evil")).sql == (
            'NOT (coalesce(contains("http_host", ?), FALSE))'
        )

    def test_guarded_comparison_under_a_not_is_wrapped_whole(self) -> None:
        assert compile_sql(~(DVAL > 1.0)).sql == (
            'NOT (coalesce(("x_value" > ? AND NOT isnan("x_value")), FALSE))'
        )

    def test_range_under_a_not_is_wrapped(self) -> None:
        assert compile_sql(~TTL.in_([(1, 64)])).sql == (
            'NOT (coalesce("ip_ttl" BETWEEN ? AND ?, FALSE))'
        )


class TestMatches:
    """matches compiles to RE2 under a portable-text guard (issue #36)."""

    def test_scalar_matches_is_guarded_regexp_matches(self) -> None:
        result = compile_sql(HOST.matches("^ex.*com$"))
        assert result.sql == (
            'CASE WHEN strlen("http_host") <> length("http_host") '
            'OR contains("http_host", chr(10)) OR contains("http_host", chr(11)) '
            'THEN error(\'remora: matches on "http_host" needs pure-ASCII text '
            "free of newline (chr(10)) and vertical tab (chr(11)) — DuckDB RE2 "
            "and Wireshark PCRE2 disagree on anything else; run this filter on "
            "the pcap path (remora.Capture)') "
            "ELSE regexp_matches(\"http_host\", ?, 'i') END"
        )
        assert result.params == ("^ex.*com$",)

    def test_negated_scalar_matches_is_null_safe(self) -> None:
        # Under a Not the leaf is coalesced like every other NULL-able leaf, so
        # a row missing the field is selected (the #36 harmonization).
        result = compile_sql(~HOST.matches("x"))
        assert result.sql == (
            'NOT (coalesce(CASE WHEN strlen("http_host") <> length("http_host") '
            'OR contains("http_host", chr(10)) OR contains("http_host", chr(11)) '
            'THEN error(\'remora: matches on "http_host" needs pure-ASCII text '
            "free of newline (chr(10)) and vertical tab (chr(11)) — DuckDB RE2 "
            "and Wireshark PCRE2 disagree on anything else; run this filter on "
            "the pcap path (remora.Capture)') "
            "ELSE regexp_matches(\"http_host\", ?, 'i') END, FALSE))"
        )
        assert result.params == ("x",)

    def test_multi_matches_is_an_any_occurrence_filter(self) -> None:
        result = compile_sql(QNAME.matches("^alpha"))
        assert result.sql.startswith(
            'len(list_filter("dns_qry_name", lambda x: CASE WHEN strlen(x)'
        )
        assert result.sql.endswith("regexp_matches(x, ?, 'i') END)) > 0")
        assert result.params == ("^alpha",)

    def test_pattern_is_bound_never_interpolated(self) -> None:
        hostile = "a'\\); DROP TABLE pkts; --"
        # A hostile pattern is still a valid common-subset regex; it must bind.
        result = compile_sql(HOST.matches(hostile))
        assert hostile not in result.sql
        assert result.params == (hostile,)

    def test_case_insensitive_flag_is_always_i(self) -> None:
        assert "'i'" in compile_sql(HOST.matches("x")).sql

    @pytest.mark.parametrize("pattern", ["a(?=b)", "(?<!x)y", "a{1001}", "(?:a{32}){32}"])
    def test_non_portable_pattern_is_refused_naming_re2(self, pattern: str) -> None:
        with pytest.raises(UnsupportedSqlExprError, match="RE2"):
            compile_sql(HOST.matches(pattern))

    @pytest.mark.parametrize("pattern", ["\u212a", "\u017f", "caf\u00e9"])
    def test_non_ascii_pattern_is_refused(self, pattern: str) -> None:
        # The reviewer's reproduction: RE2 folds U+212A onto "k" by Unicode, so
        # `HOST.matches("K")` selected the ASCII value "kelvin" that both other
        # backends reject. The value is ASCII, so the portable-text guard never
        # fires — the pattern side has to be refused instead.
        with pytest.raises(UnsupportedSqlExprError, match="RE2"):
            compile_sql(HOST.matches(pattern))

    def test_refusal_names_the_pcap_path(self) -> None:
        with pytest.raises(UnsupportedSqlExprError, match="Capture"):
            compile_sql(HOST.matches("a(?=b)"))

    def test_matches_on_a_non_string_field_is_a_user_error(self) -> None:
        # Mirrors dfilter.py and predicate.py exactly: TypeError, not Unsupported.
        with pytest.raises(TypeError, match="string fields"):
            compile_sql(PAYLOAD.matches("ab"))


HOSTILE_LITERALS = (
    "'; DROP TABLE pkts; --",
    '" OR "1"="1',
    "\\'; DELETE FROM main.pkts; --",
    "x' UNION SELECT * FROM meta.info --",
    "a\x00b",
)


class TestNoInjectionPath:
    @pytest.mark.parametrize("hostile", HOSTILE_LITERALS)
    def test_hostile_string_literal_is_bound_never_rendered(self, hostile: str) -> None:
        # Acceptance criterion 4: the literal reaches DuckDB only as a parameter.
        result = compile_sql(HOST == hostile)  # noqa: SIM300
        assert result == SqlPredicate('"http_host" = ?', (hostile,))
        assert hostile not in result.sql

    @pytest.mark.parametrize("hostile", HOSTILE_LITERALS)
    def test_hostile_needle_is_bound(self, hostile: str) -> None:
        result = compile_sql(HOST.contains(hostile))
        assert result == SqlPredicate('contains("http_host", ?)', (hostile,))

    def test_hostile_field_abbrev_cannot_escape_the_identifier(self) -> None:
        # column_name() maps every non-alphanumeric to "_", so a hostile abbrev
        # is inert before quoting even gets a say; assert both halves.
        hostile = FieldRef[str]('http.host"; DROP TABLE pkts; --', "FT_STRING", False)
        result = compile_sql(hostile == "x")
        assert result.sql == f'"{column_name(hostile.name)}" = ?'
        assert ";" not in result.sql
        assert "DROP" not in result.sql

    def test_every_placeholder_has_exactly_one_parameter(self) -> None:
        expr = (
            ((SRC == "10.0.0.1") & PORT.in_([80, 443, range(8000, 8081)]))
            | (~HOST.contains("evil"))
        ) & (V6SRC == "ff02::1")
        result = compile_sql(expr)
        assert result.sql.count("?") == len(result.params)
