"""Integration tests for airport_query coordinator -> multi-standalone Flight fan-out.

AIRPORT_DUCKDB=/path/to/build/release/duckdb \
AIRPORT_EXTENSION=/path/to/build/release/extension/airport/airport.duckdb_extension \
python -m pytest -q test/python/test_airport_query.py
"""

import json
import os
from pathlib import Path
import subprocess

import msgpack
import pyarrow as pa
import pyarrow.flight as flight
import pytest


@pytest.fixture(scope="module")
def duckdb_cli():
    binary = Path(os.environ.get("AIRPORT_DUCKDB", "build/release/duckdb")).resolve()
    assert binary.is_file(), f"Build DuckDB first or set AIRPORT_DUCKDB: {binary}"
    return binary


def run_sql(binary, sql, *, setup="", success=True):
    extension = os.environ.get(
        "AIRPORT_EXTENSION",
        str(binary.parent / "extension/airport/airport.duckdb_extension"),
    ).replace("'", "''")
    httpfs = binary.parent / "extension/httpfs/httpfs.duckdb_extension"
    load_httpfs = "LOAD '" + str(httpfs).replace("'", "''") + "';" if httpfs.is_file() else ""
    script = f".bail on\n.output /dev/null\n{load_httpfs}\nLOAD '{extension}';\n{setup}\n.output stdout\n{sql}\n"
    result = subprocess.run(
        [str(binary), "-unsigned", "-init", "/dev/null", "-json", "-batch", ":memory:"],
        input=script,
        text=True,
        capture_output=True,
        timeout=60,
    )
    assert "Sanitizer:" not in result.stderr and "runtime error:" not in result.stderr, result.stderr
    if success:
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout) if result.stdout.strip() else []
    assert result.returncode == 1, (result.returncode, result.stderr)
    return result.stderr


class AuthCheckMiddleware(flight.ServerMiddleware):
    def __init__(self, expected_token):
        self.expected_token = expected_token

    def sending_headers(self):
        return {}


class AuthCheckMiddlewareFactory(flight.ServerMiddlewareFactory):
    def __init__(self, expected_token):
        self.expected_token = expected_token

    def start_call(self, info, headers):
        if self.expected_token is not None:
            auth_vals = headers.get("authorization", [])
            expected = f"Bearer {self.expected_token}"
            if expected not in auth_vals:
                raise flight.FlightUnauthenticatedError(f"expected token for server, got {auth_vals}")
        return AuthCheckMiddleware(self.expected_token)


class StandaloneWorkerServer(flight.FlightServerBase):
    def __init__(self, table: pa.Table, *, required_token=None):
        middleware = {"auth": AuthCheckMiddlewareFactory(required_token)} if required_token else None
        super().__init__("grpc://127.0.0.1:0", middleware=middleware)
        self.table = table
        self.do_get_calls = 0

    @property
    def uri(self) -> str:
        return f"grpc://127.0.0.1:{self.port}"

    def do_get(self, context, ticket):
        self.do_get_calls += 1
        return flight.RecordBatchStream(self.table)


class CoordinatorServer(flight.FlightServerBase):
    """Airport MsgPack coordinator routing descriptors + criteria to standalone workers."""

    def __init__(self, schema: pa.Schema, routes):
        super().__init__("grpc://127.0.0.1:0")
        self.schema = schema
        # routes: list of (descriptor_name, metadata_dict, locations_list, ticket_bytes, app_metadata_bytes)
        self.routes = routes
        self.last_flight_info_criteria = None
        self.last_endpoints_criteria = None

    @property
    def uri(self) -> str:
        return f"grpc://127.0.0.1:{self.port}"

    def _matching_endpoints(self, descriptor_bytes: bytes, criteria: dict):
        desc = flight.FlightDescriptor.deserialize(descriptor_bytes)
        target = desc.command.decode("utf-8") if desc.descriptor_type == flight.DescriptorType.CMD else "/".join(
            p.decode("utf-8") for p in desc.path
        )
        matched = []
        for route_target, meta, locations, ticket, app_metadata in self.routes:
            if route_target != target:
                continue
            ok = True
            for k, v in (criteria or {}).items():
                if meta.get(k) != v:
                    ok = False
                    break
            if ok:
                matched.append(flight.FlightEndpoint(ticket, locations, app_metadata=app_metadata))
        return matched

    def do_action(self, context, action):
        payload = msgpack.unpackb(action.body.to_pybytes(), raw=False)
        if action.type == "flight_info":
            self.last_flight_info_criteria = payload.get("criteria")
            desc = flight.FlightDescriptor.deserialize(payload["descriptor"])
            info = flight.FlightInfo(self.schema, desc, [], -1, -1)
            yield info.serialize()
        elif action.type == "endpoints":
            params = payload.get("parameters", {})
            criteria = params.get("criteria", {})
            self.last_endpoints_criteria = criteria
            endpoints = self._matching_endpoints(payload["descriptor"], criteria)
            yield msgpack.packb([ep.serialize() for ep in endpoints])
        else:
            raise NotImplementedError(action.type)


def test_airport_query_filters_standalone_servers_by_criteria(duckdb_cli):
    schema = pa.schema([("id", pa.int64()), ("name", pa.string()), ("source", pa.string())])
    worker_v2_eu = StandaloneWorkerServer(
        pa.table({"id": [1, 2], "name": ["Alice", "Bob"], "source": ["eu-v2", "eu-v2"]}),
        required_token="eu-secret-token",
    )
    worker_v2_us = StandaloneWorkerServer(
        pa.table({"id": [3], "name": ["Carol"], "source": ["us-v2"]}),
    )
    worker_v1_eu = StandaloneWorkerServer(
        pa.table({"id": [99], "name": ["Legacy"], "source": ["eu-v1"]}),
    )

    with worker_v2_eu, worker_v2_us, worker_v1_eu:
        routes = [
            # Replica failover: first URI is unreachable, second is worker_v2_eu
            ("Customer", {"AppVersion": 2.01, "Region": "EU"}, ["grpc://127.0.0.1:1", worker_v2_eu.uri], b"t-eu-2", b""),
            ("Customer", {"AppVersion": 2.01, "Region": "US"}, [worker_v2_us.uri], b"t-us-2", b""),
            ("Customer", {"AppVersion": 1.0, "Region": "EU"}, [worker_v1_eu.uri], b"t-eu-1", b""),
        ]
        with CoordinatorServer(schema, routes) as coord:
            setup = f"""
            SET airport_coordinator = '{coord.uri}';
            CREATE SECRET eu_worker (TYPE airport, AUTH_TOKEN 'eu-secret-token', SCOPE '{worker_v2_eu.uri}');
            """
            # Filter by AppVersion := 2.01 -> hits worker_v2_eu (via failover + per-location secret) and worker_v2_us, skips worker_v1_eu
            rows = run_sql(
                duckdb_cli,
                "SELECT id, name, source FROM airport_query('Customer', AppVersion := 2.01) ORDER BY id;",
                setup=setup,
            )
            assert rows == [
                {"id": 1, "name": "Alice", "source": "eu-v2"},
                {"id": 2, "name": "Bob", "source": "eu-v2"},
                {"id": 3, "name": "Carol", "source": "us-v2"},
            ]
            assert coord.last_flight_info_criteria == {"AppVersion": 2.01}
            assert coord.last_endpoints_criteria == {"AppVersion": 2.01}
            assert worker_v1_eu.do_get_calls == 0

            # Filter with multiple criteria -> only worker_v2_us
            rows_us = run_sql(
                duckdb_cli,
                f"SELECT id, name FROM airport_query('{coord.uri}', 'Customer', AppVersion := 2.01, Region := 'US');",
            )
            assert rows_us == [{"id": 3, "name": "Carol"}]

            # Criteria matching zero endpoints -> empty result, no error
            rows_empty = run_sql(
                duckdb_cli,
                "SELECT * FROM airport_query('Customer', AppVersion := 9.99);",
                setup=setup,
            )
            assert rows_empty == []


def test_airport_query_skip_unreachable_endpoint(duckdb_cli):
    schema = pa.schema([("id", pa.int64())])
    healthy = StandaloneWorkerServer(pa.table({"id": [10, 20]}))
    with healthy:
        routes = [
            ("Customer", {"AppVersion": 2.01}, ["grpc://127.0.0.1:1"], b"dead", b""),
            ("Customer", {"AppVersion": 2.01}, [healthy.uri], b"alive", b""),
        ]
        with CoordinatorServer(schema, routes) as coord:
            rows = run_sql(
                duckdb_cli,
                f"SELECT id FROM airport_query('{coord.uri}', 'Customer', AppVersion := 2.01, _on_error := 'skip', _retries := 0) ORDER BY id;",
            )
            assert rows == [{"id": 10}, {"id": 20}]
