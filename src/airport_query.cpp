#include "airport_query.hpp"
#include "airport_extension.hpp"
#include "airport_flight_exception.hpp"
#include "airport_flight_stream.hpp"
#include "airport_function_description.hpp"
#include "airport_macros.hpp"
#include "airport_request_headers.hpp"
#include "airport_rpc.hpp"
#include "airport_schema_utils.hpp"
#include "airport_secrets.hpp"
#include "airport_take_flight.hpp"
#include "storage/airport_catalog_api.hpp"

#include "duckdb/parser/parsed_data/create_table_function_info.hpp"
#include <arrow/buffer.h>
#include <arrow/flight/client.h>
#include <arrow/flight/types.h>
#include <arrow/ipc/api.h>
#include "msgpack.hpp"

#include <algorithm>
#include <chrono>
#include <thread>

namespace duckdb
{
  namespace
  {
    void PackDuckDBValueToMsgPack(msgpack::packer<msgpack::sbuffer> &pk, const Value &val)
    {
      if (val.IsNull())
      {
        pk.pack_nil();
        return;
      }

      switch (val.type().id())
      {
      case LogicalTypeId::BOOLEAN:
        pk.pack(BooleanValue::Get(val));
        return;
      case LogicalTypeId::TINYINT:
      case LogicalTypeId::SMALLINT:
      case LogicalTypeId::INTEGER:
      case LogicalTypeId::BIGINT:
        pk.pack(val.GetValue<int64_t>());
        return;
      case LogicalTypeId::UTINYINT:
      case LogicalTypeId::USMALLINT:
      case LogicalTypeId::UINTEGER:
      case LogicalTypeId::UBIGINT:
        pk.pack(val.GetValue<uint64_t>());
        return;
      case LogicalTypeId::FLOAT:
      case LogicalTypeId::DOUBLE:
      case LogicalTypeId::DECIMAL:
        pk.pack(val.GetValue<double>());
        return;
      case LogicalTypeId::VARCHAR:
        pk.pack(StringValue::Get(val));
        return;
      case LogicalTypeId::BLOB:
      {
        const auto &blob = StringValue::Get(val);
        pk.pack_bin(static_cast<uint32_t>(blob.size()));
        pk.pack_bin_body(blob.data(), static_cast<uint32_t>(blob.size()));
        return;
      }
      case LogicalTypeId::LIST:
      {
        const auto &children = ListValue::GetChildren(val);
        pk.pack_array(static_cast<uint32_t>(children.size()));
        for (const auto &child : children)
        {
          PackDuckDBValueToMsgPack(pk, child);
        }
        return;
      }
      case LogicalTypeId::ARRAY:
      {
        const auto &children = ArrayValue::GetChildren(val);
        pk.pack_array(static_cast<uint32_t>(children.size()));
        for (const auto &child : children)
        {
          PackDuckDBValueToMsgPack(pk, child);
        }
        return;
      }
      case LogicalTypeId::STRUCT:
      {
        const auto &children = StructValue::GetChildren(val);
        const auto &child_types = StructType::GetChildTypes(val.type());
        pk.pack_map(static_cast<uint32_t>(children.size()));
        for (idx_t i = 0; i < children.size(); i++)
        {
          pk.pack(child_types[i].first.GetIdentifierName());
          PackDuckDBValueToMsgPack(pk, children[i]);
        }
        return;
      }
      case LogicalTypeId::MAP:
      {
        const auto &entries = MapValue::GetChildren(val);
        pk.pack_map(static_cast<uint32_t>(entries.size()));
        for (const auto &entry : entries)
        {
          const auto &kv = StructValue::GetChildren(entry);
          PackDuckDBValueToMsgPack(pk, kv[0]);
          PackDuckDBValueToMsgPack(pk, kv[1]);
        }
        return;
      }
      default:
        pk.pack(val.ToString());
        return;
      }
    }

    std::string PackCriteriaMsgPack(const std::vector<std::pair<std::string, Value>> &criteria)
    {
      msgpack::sbuffer buffer;
      msgpack::packer<msgpack::sbuffer> pk(buffer);
      pk.pack_map(static_cast<uint32_t>(criteria.size()));
      for (const auto &kv : criteria)
      {
        pk.pack(kv.first);
        PackDuckDBValueToMsgPack(pk, kv.second);
      }
      return std::string(buffer.data(), buffer.size());
    }

    std::string FormatCriteriaSummary(const std::vector<std::pair<std::string, Value>> &criteria)
    {
      std::string out;
      for (size_t i = 0; i < criteria.size(); i++)
      {
        if (i > 0)
        {
          out += ", ";
        }
        out += criteria[i].first + "=" + criteria[i].second.ToString();
      }
      return out;
    }

    std::unique_ptr<arrow::flight::FlightInfo> FetchCoordinatorFlightInfo(
        const std::shared_ptr<flight::FlightClient> &flight_client,
        const AirportTakeFlightParameters &params,
        const flight::FlightDescriptor &descriptor,
        const std::string &trace_uuid,
        const AirportLocationDescriptor &location_descriptor)
    {
      const auto &server_location = params.server_location();

      arrow::flight::FlightCallOptions call_options;
      airport_add_normal_headers(call_options, params, trace_uuid, descriptor);
      if (params.timeout_ms() > 0)
      {
        call_options.timeout = arrow::flight::TimeoutDuration(static_cast<double>(params.timeout_ms()) / 1000.0);
      }

      std::string serialized_descriptor;
      AIRPORT_ASSIGN_OR_RAISE_CONTAINER(
          serialized_descriptor,
          descriptor.SerializeToString(),
          &location_descriptor,
          "airport_query: serialize flight descriptor");

      // Pack Airport MsgPack "flight_info" action with criteria map included.
      msgpack::sbuffer buffer;
      msgpack::packer<msgpack::sbuffer> pk(buffer);
      pk.pack_map(4);
      pk.pack(std::string("descriptor"));
      pk.pack(serialized_descriptor);
      pk.pack(std::string("at_unit"));
      pk.pack(params.at_unit());
      pk.pack(std::string("at_value"));
      pk.pack(params.at_value());
      pk.pack(std::string("criteria"));
      const auto &criteria_raw = params.criteria_msgpack();
      buffer.write(criteria_raw.data(), criteria_raw.size());

      arrow::flight::Action action{"flight_info", arrow::Buffer::FromString(std::string(buffer.data(), buffer.size()))};

      arrow::flight::FlightCallOptions action_options = call_options;
      action_options.headers.emplace_back("airport-action-name", action.type);

      const int64_t max_retries = std::max<int64_t>(0, params.retries());
      std::unique_ptr<arrow::flight::ResultStream> action_results;
      arrow::Status invoke_status;
      bool fallback_to_get_flight_info = false;

      for (int64_t attempt = 0; attempt <= max_retries; attempt++)
      {
        auto invoke_result = flight_client->DoAction(action_options, action);
        if (invoke_result.ok())
        {
          action_results = std::move(invoke_result).ValueUnsafe();
          invoke_status = arrow::Status::OK();
          break;
        }
        invoke_status = invoke_result.status();
        if (invoke_status.IsNotImplemented())
        {
          fallback_to_get_flight_info = true;
          break;
        }
        if (attempt < max_retries && invoke_status.IsIOError())
        {
          auto delay_ms = std::min<int64_t>(2000, 50LL << std::min<int64_t>(attempt, 6));
          std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));
          continue;
        }
        throw AirportFlightException(server_location, descriptor, invoke_status, "airport_query: flight_info invoke");
      }

      if (!fallback_to_get_flight_info)
      {
        std::unique_ptr<arrow::flight::Result> result_buffer;
        for (int64_t attempt = 0; attempt <= max_retries; attempt++)
        {
          auto next_result = action_results->Next();
          if (next_result.ok())
          {
            result_buffer = std::move(next_result).ValueUnsafe();
            break;
          }
          auto next_status = next_result.status();
          if (next_status.IsNotImplemented())
          {
            fallback_to_get_flight_info = true;
            break;
          }
          if (attempt < max_retries && next_status.IsIOError())
          {
            auto delay_ms = std::min<int64_t>(2000, 50LL << std::min<int64_t>(attempt, 6));
            std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));
            continue;
          }
          throw AirportFlightException(server_location, descriptor, next_status, "airport_query: flight_info read");
        }

        if (!fallback_to_get_flight_info)
        {
          AIRPORT_ARROW_ASSERT_OK_LOCATION(action_results->Drain(), server_location, "airport_query: flight_info drain");
          if (!result_buffer || !result_buffer->body)
          {
            throw AirportFlightException(server_location, descriptor, "empty result", "airport_query: flight_info returned empty result");
          }

          std::string_view serialized_flight_info(
              reinterpret_cast<const char *>(result_buffer->body->data()),
              result_buffer->body->size());

          std::unique_ptr<arrow::flight::FlightInfo> retrieved_flight_info;
          AIRPORT_ASSIGN_OR_RAISE_CONTAINER(
              retrieved_flight_info,
              arrow::flight::FlightInfo::Deserialize(serialized_flight_info),
              &location_descriptor,
              "airport_query: deserialize flight info");
          return retrieved_flight_info;
        }
      }

      // Fallback for coordinators that implement standard GetFlightInfo instead of the flight_info action.
      std::unique_ptr<arrow::flight::FlightInfo> retrieved_flight_info;
      AIRPORT_ASSIGN_OR_RAISE_CONTAINER(
          retrieved_flight_info,
          flight_client->GetFlightInfo(call_options, descriptor),
          &location_descriptor,
          "airport_query: GetFlightInfo");
      return retrieved_flight_info;
    }

    unique_ptr<FunctionData> AirportQueryBindInternal(
        ClientContext &context,
        TableFunctionBindInput &input,
        const std::string &explicit_location,
        const Value &descriptor_value,
        vector<LogicalType> &return_types,
        vector<Identifier> &names)
    {
      std::string server_location = explicit_location;
      std::string auth_token;
      std::string secret_name;
      std::string at_unit;
      std::string at_value;
      std::string auth_mode = "per_location";
      int64_t timeout_ms = 0;
      int64_t retries = 2;
      std::string on_error = "fail";
      std::vector<std::pair<std::string, std::string>> extra_headers;
      std::vector<std::pair<std::string, Value>> criteria;

      for (const auto &kv : input.named_parameters)
      {
        const auto raw_name = kv.first.GetIdentifierName();
        const auto lower_name = StringUtil::Lower(raw_name);
        const auto &val = kv.second;

        if (lower_name == "_location")
        {
          if (!val.IsNull())
          {
            server_location = val.ToString();
          }
        }
        else if (lower_name == "_auth_token")
        {
          if (!val.IsNull())
          {
            auth_token = val.ToString();
          }
        }
        else if (lower_name == "_secret")
        {
          if (!val.IsNull())
          {
            secret_name = val.ToString();
          }
        }
        else if (lower_name == "_at_unit")
        {
          if (!val.IsNull())
          {
            at_unit = val.ToString();
          }
        }
        else if (lower_name == "_at_value")
        {
          if (!val.IsNull())
          {
            at_value = val.ToString();
          }
        }
        else if (lower_name == "_auth_mode")
        {
          if (!val.IsNull())
          {
            auth_mode = StringUtil::Lower(val.ToString());
            if (auth_mode != "per_location" && auth_mode != "forward" && auth_mode != "none")
            {
              throw InvalidInputException("airport_query: _auth_mode must be 'per_location', 'forward', or 'none', got '%s'", auth_mode);
            }
          }
        }
        else if (lower_name == "_timeout_ms")
        {
          if (!val.IsNull())
          {
            timeout_ms = val.DefaultCastAs(LogicalType::BIGINT).GetValue<int64_t>();
            if (timeout_ms < 0)
            {
              throw InvalidInputException("airport_query: _timeout_ms must be >= 0");
            }
          }
        }
        else if (lower_name == "_retries")
        {
          if (!val.IsNull())
          {
            retries = val.DefaultCastAs(LogicalType::BIGINT).GetValue<int64_t>();
            if (retries < 0)
            {
              throw InvalidInputException("airport_query: _retries must be >= 0");
            }
          }
        }
        else if (lower_name == "_on_error")
        {
          if (!val.IsNull())
          {
            on_error = StringUtil::Lower(val.ToString());
            if (on_error != "fail" && on_error != "skip")
            {
              throw InvalidInputException("airport_query: _on_error must be 'fail' or 'skip', got '%s'", on_error);
            }
          }
        }
        else if (lower_name == "_headers")
        {
          if (!val.IsNull())
          {
            if (val.type().id() != LogicalTypeId::MAP)
            {
              throw InvalidInputException("airport_query: _headers must be a MAP(VARCHAR, VARCHAR)");
            }
            for (const auto &entry : MapValue::GetChildren(val))
            {
              const auto &pair_children = StructValue::GetChildren(entry);
              extra_headers.emplace_back(pair_children[0].ToString(), pair_children[1].ToString());
            }
          }
        }
        else
        {
          // Every other named argument is an endpoint-filtering criterion sent to the coordinator.
          criteria.emplace_back(raw_name, val);
        }
      }

      if (server_location.empty())
      {
        Value setting_val;
        if (context.TryGetCurrentSetting("airport_coordinator", setting_val) && !setting_val.IsNull())
        {
          server_location = setting_val.ToString();
        }
      }

      if (server_location.empty())
      {
        throw BinderException(
            "airport_query: no coordinator location specified. Pass _location := 'grpc://...', "
            "call airport_query('grpc://...', descriptor, ...), or run SET airport_coordinator = 'grpc://...';");
      }

      if (descriptor_value.IsNull())
      {
        throw BinderException("airport_query: descriptor cannot be NULL");
      }

      auto descriptor = AirportFlightDescriptorFromValue(descriptor_value);

      AirportTakeFlightParameters params(server_location, context);
      params.set_secret_name(secret_name);
      params.set_auth_token(AirportAuthTokenForLocation(context, server_location, secret_name, auth_token));
      params.set_at_unit(at_unit);
      params.set_at_value(at_value);
      params.set_auth_mode(auth_mode);
      params.set_timeout_ms(timeout_ms);
      params.set_retries(retries);
      params.set_on_error(on_error);
      params.set_criteria_msgpack(PackCriteriaMsgPack(criteria));
      params.set_criteria_summary(FormatCriteriaSummary(criteria));
      for (const auto &hdr : extra_headers)
      {
        params.add_header(hdr.first, hdr.second);
      }

      const auto trace_uuid = airport_trace_id();
      AirportLocationDescriptor location_descriptor(server_location, descriptor);
      auto flight_client = AirportAPI::FlightClientForLocation(server_location);

      auto retrieved_flight_info = FetchCoordinatorFlightInfo(
          flight_client,
          params,
          descriptor,
          trace_uuid,
          location_descriptor);

      int64_t estimated_records = retrieved_flight_info->total_records();

      arrow::ipc::DictionaryMemo dictionary_memo;
      std::shared_ptr<arrow::Schema> schema;
      AIRPORT_ASSIGN_OR_RAISE_CONTAINER(
          schema,
          retrieved_flight_info->GetSchema(&dictionary_memo),
          &location_descriptor,
          "airport_query: GetSchema");

      auto ret = make_uniq<AirportTakeFlightBindData>(
          (stream_factory_produce_t)&AirportCreateStream,
          trace_uuid,
          estimated_records,
          params,
          std::nullopt,
          schema,
          descriptor,
          nullptr,
          nullptr);

      vector<string> string_names;
      AirportExamineSchema(context,
                           ret->schema_root,
                           &ret->arrow_table,
                           &return_types,
                           &string_names,
                           nullptr,
                           &ret->rowid_column_index,
                           true);
      for (auto &name : string_names)
      {
        names.emplace_back(name);
      }

      ret->set_types_and_names(return_types, IdentifiersToStrings(names));
      return ret;
    }

    unique_ptr<FunctionData> AirportQueryBindDefaultCoordinator(
        ClientContext &context,
        TableFunctionBindInput &input,
        vector<LogicalType> &return_types,
        vector<Identifier> &names)
    {
      return AirportQueryBindInternal(context, input, "", input.inputs[0], return_types, names);
    }

    unique_ptr<FunctionData> AirportQueryBindWithLocation(
        ClientContext &context,
        TableFunctionBindInput &input,
        vector<LogicalType> &return_types,
        vector<Identifier> &names)
    {
      if (input.inputs[0].IsNull())
      {
        throw BinderException("airport_query: coordinator location cannot be NULL");
      }
      return AirportQueryBindInternal(context, input, input.inputs[0].ToString(), input.inputs[1], return_types, names);
    }

    void ConfigureAirportQueryFunction(TableFunction &fn, vector<string> positional_names)
    {
      AirportNamePositionalParameters(fn, positional_names);
      // Accept arbitrary named criteria (e.g. AppVersion := 2.01, Region := 'EU')
      // as well as underscore-prefixed client options (_location, _auth_mode, _timeout_ms, _retries, _on_error).
      fn.GetSignature().AddKwargs("criteria", LogicalType::ANY);
      fn.pushdown_complex_filter = AirportTakeFlightComplexFilterPushdown;
      fn.cardinality = AirportTakeFlightCardinality;
      fn.to_string = AirportTakeFlightToString;
      fn.projection_pushdown = true;
      fn.filter_pushdown = false;
      fn.table_scan_progress = AirportTakeFlightScanProgress;
    }
  } // namespace

  void AirportAddQueryFunction(ExtensionLoader &loader)
  {
    auto query_function_set = TableFunctionSet("airport_query");

    // Overload 1: airport_query(descriptor, **criteria) using SET airport_coordinator or _location
    auto query_with_default_coordinator = TableFunction(
        "airport_query",
        {LogicalType::ANY},
        AirportTakeFlight,
        AirportQueryBindDefaultCoordinator,
        AirportArrowScanInitGlobal,
        AirportArrowScanInitLocal);
    ConfigureAirportQueryFunction(query_with_default_coordinator, {"descriptor"});
    query_function_set.AddFunction(query_with_default_coordinator);

    // Overload 2: airport_query(location, descriptor, **criteria)
    auto query_with_location = TableFunction(
        "airport_query",
        {LogicalType::VARCHAR, LogicalType::ANY},
        AirportTakeFlight,
        AirportQueryBindWithLocation,
        AirportArrowScanInitGlobal,
        AirportArrowScanInitLocal);
    ConfigureAirportQueryFunction(query_with_location, {"location", "descriptor"});
    query_function_set.AddFunction(query_with_location);

    CreateTableFunctionInfo info(query_function_set);
    info.on_conflict = OnCreateConflict::ALTER_ON_CONFLICT;

    FunctionDescription default_coord_desc;
    AirportSetTableFunctionParameters(default_coord_desc, query_with_default_coordinator, {"descriptor"});
    default_coord_desc.description =
        "Query an Airport Arrow Flight coordinator using arbitrary named endpoint-filtering criteria "
        "(using the airport_coordinator setting or _location).";
    default_coord_desc.examples = {"SELECT * FROM airport_query('Customer', AppVersion := 2.01);"};
    default_coord_desc.categories = {"airport"};
    info.descriptions.push_back(std::move(default_coord_desc));

    FunctionDescription explicit_loc_desc;
    AirportSetTableFunctionParameters(explicit_loc_desc, query_with_location, {"location", "descriptor"});
    explicit_loc_desc.description =
        "Query an Airport Arrow Flight coordinator at the given location using arbitrary named endpoint-filtering criteria.";
    explicit_loc_desc.examples = {"SELECT * FROM airport_query('grpc://localhost:8815', 'Customer', AppVersion := 2.01);"};
    explicit_loc_desc.categories = {"airport"};
    info.descriptions.push_back(std::move(explicit_loc_desc));

    loader.RegisterFunction(info);
  }

} // namespace duckdb
