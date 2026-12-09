#include "duckdb.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/secret/secret_manager.hpp"

#include "airport_secrets.hpp"
#include "airport_flight_exception.hpp"
#include "airport_request_headers.hpp"
#include "storage/airport_catalog_api.hpp"
#include "yyjson.hpp"

#include <arrow/flight/client.h>
#include <arrow/flight/types.h>

#include <chrono>
#include <cstdlib>
#include <fstream>
#include <mutex>
#include <optional>
#include <sstream>
#include <unordered_map>

namespace duckdb
{
  namespace
  {
    struct CachedBearerToken
    {
      string token;
      std::chrono::system_clock::time_point expires_at;
    };

    std::mutex &GetTokenCacheMutex()
    {
      static std::mutex m;
      return m;
    }

    std::unordered_map<string, CachedBearerToken> &GetTokenCache()
    {
      static std::unordered_map<string, CachedBearerToken> cache;
      return cache;
    }

    string TrimWhitespace(const string &input)
    {
      size_t start = 0;
      while (start < input.size() && std::isspace(static_cast<unsigned char>(input[start])))
      {
        start++;
      }
      size_t end = input.size();
      while (end > start && std::isspace(static_cast<unsigned char>(input[end - 1])))
      {
        end--;
      }
      return input.substr(start, end - start);
    }

    string StripBearerPrefix(const string &raw)
    {
      auto trimmed = TrimWhitespace(raw);
      if (trimmed.size() >= 7 && StringUtil::CIEquals(trimmed.substr(0, 7), "Bearer "))
      {
        return TrimWhitespace(trimmed.substr(7));
      }
      return trimmed;
    }

    std::optional<string> Base64UrlDecode(const string &input)
    {
      static constexpr int8_t kTable[256] = {
          -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
          -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
          -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, 62, -1, 63,
          52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, -1, -1, -1,
          -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
          15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, 63,
          -1, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
          41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1,
          -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
          -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
          -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
          -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
          -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
          -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
          -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
          -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1};

      string out;
      out.reserve((input.size() * 3) / 4);
      int val = 0;
      int valb = -8;
      for (unsigned char c : input)
      {
        if (c == '=')
        {
          break;
        }
        int8_t d = kTable[c];
        if (d == -1)
        {
          return std::nullopt;
        }
        val = (val << 6) + d;
        valb += 6;
        if (valb >= 0)
        {
          out.push_back(static_cast<char>((val >> valb) & 0xFF));
          valb -= 8;
        }
      }
      return out;
    }

    std::chrono::system_clock::time_point ExtractJwtExpiryOrDefault(const string &jwt)
    {
      auto fallback = std::chrono::system_clock::now() + std::chrono::seconds(300);
      auto first_dot = jwt.find('.');
      if (first_dot == string::npos)
      {
        return fallback;
      }
      auto second_dot = jwt.find('.', first_dot + 1);
      if (second_dot == string::npos)
      {
        return fallback;
      }

      auto payload_opt = Base64UrlDecode(jwt.substr(first_dot + 1, second_dot - first_dot - 1));
      if (!payload_opt.has_value())
      {
        return fallback;
      }

      auto *doc = duckdb_yyjson::yyjson_read(payload_opt->data(), payload_opt->size(), 0);
      if (!doc)
      {
        return fallback;
      }
      auto *root = duckdb_yyjson::yyjson_doc_get_root(doc);
      auto *exp_val = duckdb_yyjson::yyjson_obj_get(root, "exp");
      std::optional<int64_t> exp_epoch;
      if (exp_val && duckdb_yyjson::yyjson_is_int(exp_val))
      {
        exp_epoch = duckdb_yyjson::yyjson_get_sint(exp_val);
      }
      else if (exp_val && duckdb_yyjson::yyjson_is_real(exp_val))
      {
        exp_epoch = static_cast<int64_t>(duckdb_yyjson::yyjson_get_real(exp_val));
      }
      duckdb_yyjson::yyjson_doc_free(doc);

      if (!exp_epoch.has_value())
      {
        return fallback;
      }
      return std::chrono::system_clock::from_time_t(static_cast<std::time_t>(*exp_epoch));
    }

    string ExchangeBasicCredentialsForBearerToken(const string &server_location,
                                                  const string &username,
                                                  const string &password,
                                                  bool force_refresh)
    {
      const string cache_key = server_location + string(1, '\0') + username + string(1, '\0') + password;
      const auto now = std::chrono::system_clock::now();
      constexpr auto kRefreshLeeway = std::chrono::seconds(30);

      if (!force_refresh)
      {
        std::lock_guard<std::mutex> lock(GetTokenCacheMutex());
        auto it = GetTokenCache().find(cache_key);
        if (it != GetTokenCache().end() && now + kRefreshLeeway < it->second.expires_at)
        {
          return it->second.token;
        }
      }

      auto flight_client = AirportAPI::FlightClientForLocation(server_location);
      arrow::flight::FlightCallOptions call_options;
      airport_add_standard_headers(call_options, server_location);

      auto auth_result = flight_client->AuthenticateBasicToken(call_options, username, password);
      if (!auth_result.ok())
      {
        throw AirportFlightException(
            server_location,
            auth_result.status(),
            "AuthenticateBasicToken failed for user '" + username + "'");
      }

      auto token = StripBearerPrefix(auth_result.ValueUnsafe().second);
      if (token.empty())
      {
        throw AirportFlightException(
            server_location,
            "AuthenticateBasicToken returned an empty bearer token");
      }

      auto expires_at = ExtractJwtExpiryOrDefault(token);
      {
        std::lock_guard<std::mutex> lock(GetTokenCacheMutex());
        GetTokenCache()[cache_key] = CachedBearerToken{token, expires_at};
      }
      return token;
    }

    string ReadTokenFromFile(const string &path)
    {
      std::ifstream file(path);
      if (!file.is_open())
      {
        throw IOException("Airport secret: failed to open token_file '%s'", path);
      }
      std::ostringstream ss;
      ss << file.rdbuf();
      return StripBearerPrefix(ss.str());
    }

    string ResolveTokenFromSecret(const KeyValueSecret &kv_secret,
                                  const string &server_location,
                                  bool force_refresh)
    {
      // 1. Dynamic file-based token (e.g. rotated K8s / Vault / CLI JWT file)
      Value token_file_val = kv_secret.TryGetValue("token_file");
      if (!token_file_val.IsNull())
      {
        auto path = token_file_val.ToString();
        if (!path.empty())
        {
          return ReadTokenFromFile(path);
        }
      }

      // 2. Dynamic environment variable token
      Value auth_env_val = kv_secret.TryGetValue("auth_env");
      if (!auth_env_val.IsNull())
      {
        auto env_name = auth_env_val.ToString();
        if (!env_name.empty())
        {
          const char *env_val = std::getenv(env_name.c_str());
          if (!env_val || *env_val == '\0')
          {
            throw InvalidInputException(
                "Airport secret: environment variable '%s' is not set or empty", env_name);
          }
          return StripBearerPrefix(string(env_val));
        }
      }

      // 3. Arrow Flight Basic-to-JWT Handshake with automatic expiry caching/refresh
      Value username_val = kv_secret.TryGetValue("username");
      if (!username_val.IsNull())
      {
        auto username = username_val.ToString();
        if (!username.empty())
        {
          Value password_val = kv_secret.TryGetValue("password");
          string password = password_val.IsNull() ? "" : password_val.ToString();
          return ExchangeBasicCredentialsForBearerToken(
              server_location, username, password, force_refresh);
        }
      }

      // 4. Static Bearer token / JWT
      Value auth_token_val = kv_secret.TryGetValue("auth_token");
      if (!auth_token_val.IsNull())
      {
        return StripBearerPrefix(auth_token_val.ToString());
      }
      return "";
    }

    unique_ptr<SecretEntry> GetSecretByNameInternal(SecretManager &secret_manager,
                                                    CatalogTransaction transaction,
                                                    const string &secret_name)
    {
      auto secret_entry = secret_manager.GetSecretByName(transaction, secret_name, "memory");
      if (secret_entry)
      {
        return secret_entry;
      }
      secret_entry = secret_manager.GetSecretByName(transaction, secret_name, "local_file");
      if (secret_entry)
      {
        return secret_entry;
      }
      return nullptr;
    }

    string AuthTokenForLocationInternal(SecretManager &secret_manager,
                                        CatalogTransaction transaction,
                                        const string &server_location,
                                        const string &secret_name,
                                        const string &auth_token,
                                        bool force_refresh)
    {
      if (!auth_token.empty())
      {
        return StripBearerPrefix(auth_token);
      }

      if (!secret_name.empty())
      {
        auto secret_entry = GetSecretByNameInternal(secret_manager, transaction, secret_name);
        if (!secret_entry)
        {
          throw BinderException("Secret with name \"%s\" not found", secret_name);
        }
        const auto &kv_secret = dynamic_cast<const KeyValueSecret &>(*secret_entry->secret);
        return ResolveTokenFromSecret(kv_secret, server_location, force_refresh);
      }

      auto secret_match = secret_manager.LookupSecret(transaction, server_location, "airport");
      if (secret_match.HasMatch())
      {
        const auto &kv_secret = dynamic_cast<const KeyValueSecret &>(*secret_match.secret_entry->secret);
        return ResolveTokenFromSecret(kv_secret, server_location, force_refresh);
      }
      return "";
    }
  } // namespace

  unique_ptr<SecretEntry> AirportGetSecretByName(ClientContext &context, const string &secret_name)
  {
    auto &secret_manager = SecretManager::Get(context);
    auto transaction = CatalogTransaction::GetSystemCatalogTransaction(context);
    return GetSecretByNameInternal(secret_manager, transaction, secret_name);
  }

  unique_ptr<SecretEntry> AirportGetSecretByName(DatabaseInstance &db, const string &secret_name)
  {
    auto &secret_manager = SecretManager::Get(db);
    auto transaction = CatalogTransaction::GetSystemTransaction(db);
    return GetSecretByNameInternal(secret_manager, transaction, secret_name);
  }

  SecretMatch AirportGetSecretByPath(ClientContext &context, const string &path)
  {
    auto &secret_manager = SecretManager::Get(context);
    auto transaction = CatalogTransaction::GetSystemCatalogTransaction(context);
    return secret_manager.LookupSecret(transaction, path, "airport");
  }

  SecretMatch AirportGetSecretByPath(DatabaseInstance &db, const string &path)
  {
    auto &secret_manager = SecretManager::Get(db);
    auto transaction = CatalogTransaction::GetSystemTransaction(db);
    return secret_manager.LookupSecret(transaction, path, "airport");
  }

  string AirportAuthTokenForLocation(ClientContext &context,
                                     const string &server_location,
                                     const string &secret_name,
                                     const string &auth_token,
                                     bool force_refresh)
  {
    auto &secret_manager = SecretManager::Get(context);
    auto transaction = CatalogTransaction::GetSystemCatalogTransaction(context);
    return AuthTokenForLocationInternal(
        secret_manager, transaction, server_location, secret_name, auth_token, force_refresh);
  }

  string AirportAuthTokenForLocation(DatabaseInstance &db,
                                     const string &server_location,
                                     const string &secret_name,
                                     const string &auth_token,
                                     bool force_refresh)
  {
    auto &secret_manager = SecretManager::Get(db);
    auto transaction = CatalogTransaction::GetSystemTransaction(db);
    return AuthTokenForLocationInternal(
        secret_manager, transaction, server_location, secret_name, auth_token, force_refresh);
  }

  void AirportInvalidateCachedAuthToken(const string &server_location)
  {
    std::lock_guard<std::mutex> lock(GetTokenCacheMutex());
    const string prefix = server_location + string(1, '\0');
    for (auto it = GetTokenCache().begin(); it != GetTokenCache().end();)
    {
      if (it->first.compare(0, prefix.size(), prefix) == 0)
      {
        it = GetTokenCache().erase(it);
      }
      else
      {
        ++it;
      }
    }
  }

  bool AirportStatusIsUnauthenticated(const arrow::Status &status)
  {
    auto detail = arrow::flight::FlightStatusDetail::UnwrapStatus(status);
    return detail && detail->code() == arrow::flight::FlightStatusCode::Unauthenticated;
  }
}
