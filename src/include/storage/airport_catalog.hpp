#pragma once

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/common/enums/access_mode.hpp"
#include "airport_secrets.hpp"
#include "storage/airport_schema_set.hpp"

namespace duckdb
{
  class AirportSchemaEntry;

  struct AirportAttachParameters
  {
    AirportAttachParameters(DatabaseInstance &db,
                            const string &location,
                            const string &explicit_auth_token,
                            const string &secret_name,
                            const string &criteria)
        : db_(db),
          location_(location),
          explicit_auth_token_(explicit_auth_token),
          secret_name_(secret_name),
          criteria_(criteria)
    {
    }

    const string &location() const
    {
      return location_;
    }

    string auth_token(bool force_refresh = false) const
    {
      return AirportAuthTokenForLocation(db_, location_, secret_name_, explicit_auth_token_, force_refresh);
    }

    const string &explicit_auth_token() const
    {
      return explicit_auth_token_;
    }

    const string &secret_name() const
    {
      return secret_name_;
    }

    const string &criteria() const
    {
      return criteria_;
    }

  private:
    DatabaseInstance &db_;
    // The location of the flight server.
    string location_;
    // Optional explicit authorization token passed directly on ATTACH.
    string explicit_auth_token_;
    // The name of the secret to use.
    string secret_name_;
    // The criteria to pass to the flight server when listing flights.
    string criteria_;
  };

  class AirportClearCacheFunction : public TableFunction
  {
  public:
    AirportClearCacheFunction();

    static void ClearCacheOnSetting(ClientContext &context, SetScope scope, Value &parameter);
  };

  class AirportCatalog : public Catalog
  {
  public:
    explicit AirportCatalog(AttachedDatabase &db_p, const string &internal_name, AccessMode access_mode,
                            AirportAttachParameters attach_params);
    ~AirportCatalog() override;

  public:
    void Initialize(bool load_builtin) override;
    string GetCatalogType() override
    {
      return "airport";
    }

    optional<Identifier> GetDefaultSchema() const override;

    bool SupportsTimeTravel() const override
    {
      return true;
    }

    optional_ptr<CatalogEntry> CreateSchema(CatalogTransaction transaction, CreateSchemaInfo &info) override;

    void ScanSchemas(ClientContext &context, std::function<void(SchemaCatalogEntry &)> callback) override;

    optional_ptr<SchemaCatalogEntry> LookupSchema(CatalogTransaction transaction,
                                                  const EntryLookupInfo &schema_lookup,
                                                  OnEntryNotFound if_not_found) override;

    PhysicalOperator &PlanCreateTableAs(ClientContext &context, PhysicalPlanGenerator &planner,
                                        LogicalCreateTable &op, PhysicalOperator &plan) override;
    PhysicalOperator &PlanInsert(ClientContext &context, PhysicalPlanGenerator &planner, LogicalInsert &op,
                                 optional_ptr<PhysicalOperator> plan) override;
    PhysicalOperator &PlanDelete(ClientContext &context, PhysicalPlanGenerator &planner, LogicalDelete &op,
                                 PhysicalOperator &plan) override;

    PhysicalOperator &PlanUpdate(ClientContext &context, PhysicalPlanGenerator &planner, LogicalUpdate &op,
                                 PhysicalOperator &plan) override;

    unique_ptr<LogicalOperator> BindCreateIndex(Binder &binder, CreateStatement &stmt, TableCatalogEntry &table,
                                                unique_ptr<LogicalOperator> plan) override;

    DatabaseSize GetDatabaseSize(ClientContext &context) override;

    //! Whether or not this is an in-memory database
    bool InMemory() override;
    string GetDBPath() override;

    void ClearCache();

    optional_idx GetCatalogVersion(ClientContext &context) override;

    void SetLoadedCatalogVersion(AirportGetCatalogVersionResult &result)
    {
      loaded_catalog_version = result;
    }

    std::optional<string> GetTransactionIdentifier();

    const string &internal_name() const
    {
      return internal_name_;
    }

    const std::shared_ptr<AirportAttachParameters> &attach_parameters() const
    {
      return attach_parameters_;
    }

    const AccessMode &access_mode() const
    {
      return access_mode_;
    }

  private:
    void DropSchema(ClientContext &context, DropInfo &info) override;

  private:
    // Track what version of the catalog has been loaded.
    std::optional<AirportGetCatalogVersionResult> loaded_catalog_version = std::nullopt;

    std::shared_ptr<arrow::flight::FlightClient> flight_client_;
    AccessMode access_mode_;
    std::shared_ptr<AirportAttachParameters> attach_parameters_;
    string internal_name_;
    AirportSchemaSet schemas;
    string default_schema_;
  };
}
