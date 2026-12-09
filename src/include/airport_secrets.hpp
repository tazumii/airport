#pragma once
#include "duckdb/main/secret/secret_manager.hpp"
#include <arrow/status.h>

namespace duckdb
{
  unique_ptr<SecretEntry> AirportGetSecretByName(ClientContext &context, const string &secret_name);
  unique_ptr<SecretEntry> AirportGetSecretByName(DatabaseInstance &db, const string &secret_name);

  SecretMatch AirportGetSecretByPath(ClientContext &context, const string &path);
  SecretMatch AirportGetSecretByPath(DatabaseInstance &db, const string &path);

  string AirportAuthTokenForLocation(ClientContext &context,
                                     const string &server_location,
                                     const string &secret_name,
                                     const string &auth_token,
                                     bool force_refresh = false);

  string AirportAuthTokenForLocation(DatabaseInstance &db,
                                     const string &server_location,
                                     const string &secret_name,
                                     const string &auth_token,
                                     bool force_refresh = false);

  void AirportInvalidateCachedAuthToken(const string &server_location);

  bool AirportStatusIsUnauthenticated(const arrow::Status &status);
}
