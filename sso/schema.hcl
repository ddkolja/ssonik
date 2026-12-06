schema "public" {}

table "sso_client" {
  schema = schema.public
  column "id" {
    type = text
    null = false
  }
  column "name" {
    type = text
    null = false
    default = ""
  }
  column "hashed_secret" {
    type = bytea
    null = false
  }
  column "public" {
    type = boolean
    null = false
    default = false
  }
  column "grant_types" {
    type = text
    null = false
    default = "authorization_code"
  }
  column "response_types" {
    type = text
    null = false
    default = "code"
  }
  column "scopes" {
    type = text
    null = false
    default = "openid profile email offline_access"
  }
  column "audience" {
    type = text
    null = false
    default = ""
  }
  column "created_at" {
    type = timestamptz
    null = false
    default = sql("now()")
  }
  primary_key {
    columns = [column.id]
  }
}

table "sso_client_redirect" {
  schema = schema.public
  column "client_id" {
    type = text
    null = false
  }
  column "uri" {
    type = text
    null = false
  }
  primary_key {
    columns = [column.client_id, column.uri]
  }
  foreign_key "sso_client_redirect_client_fk" {
    columns     = [column.client_id]
    ref_columns = [table.sso_client.column.id]
    on_delete   = CASCADE
  }
}

table "sso_client_assertion" {
  schema = schema.public
  column "jti" {
    type = text
    null = false
  }
  column "exp" {
    type = timestamptz
    null = false
  }
  primary_key {
    columns = [column.jti]
  }
}

table "sso_user" {
  schema = schema.public
  column "id" {
    type = uuid
    null = false
    default = sql("gen_random_uuid()")
  }
  column "legacy_wp_id" {
    type = bigint
    null = true
  }
  column "email" {
    type = text
    null = true
  }
  column "email_verified" {
    type = boolean
    null = false
    default = false
  }
  column "email_required" {
    type = boolean
    null = false
    default = false
  }
  column "name" {
    type = text
    null = false
    default = ""
  }
  column "created_at" {
    type = timestamptz
    null = false
    default = sql("now()")
  }
  column "updated_at" {
    type = timestamptz
    null = false
    default = sql("now()")
  }
  column "deleted_at" {
    type = timestamptz
    null = true
  }
  primary_key {
    columns = [column.id]
  }
  index "sso_user_legacy_wp_id_key" {
    unique = true
    columns = [column.legacy_wp_id]
  }
  index "sso_user_email_key" {
    unique = true
    columns = [column.email]
  }
}

table "sso_identity" {
  schema = schema.public
  column "provider" {
    type = text
    null = false
  }
  column "subject" {
    type = text
    null = false
  }
  column "user_id" {
    type = uuid
    null = false
  }
  column "email" {
    type = text
    null = true
  }
  column "email_verified" {
    type = boolean
    null = false
    default = false
  }
  column "created_at" {
    type = timestamptz
    null = false
    default = sql("now()")
  }
  column "last_login" {
    type = timestamptz
    null = false
    default = sql("now()")
  }
  primary_key {
    columns = [column.provider, column.subject]
  }
  index "sso_identity_user_provider_key" {
    unique = true
    columns = [column.user_id, column.provider]
  }
  index "sso_identity_email_idx" {
    columns = [column.email]
  }
  foreign_key "sso_identity_user_fk" {
    columns = [column.user_id]
    ref_columns = [table.sso_user.column.id]
    on_delete = CASCADE
  }
}

table "sso_login_token" {
  schema = schema.public
  column "token_hash" {
    type = bytea
    null = false
  }
  column "email" {
    type = text
    null = false
  }
  column "user_id" {
    type = uuid
    null = true
  }
  column "expires_at" {
    type = timestamptz
    null = false
  }
  column "used_at" {
    type = timestamptz
    null = true
  }
  column "created_at" {
    type = timestamptz
    null = false
    default = sql("now()")
  }
  primary_key {
    columns = [column.token_hash]
  }
  foreign_key "sso_login_token_user_fk" {
    columns     = [column.user_id]
    ref_columns = [table.sso_user.column.id]
    on_delete   = CASCADE
  }
}

table "sso_session" {
  schema = schema.public
  column "token_hash" {
    type = bytea
    null = false
  }
  column "user_id" {
    type = uuid
    null = false
  }
  column "csrf" {
    type = text
    null = false
  }
  column "created_at" {
    type = timestamptz
    null = false
    default = sql("now()")
  }
  column "expires_at" {
    type = timestamptz
    null = false
  }
  primary_key {
    columns = [column.token_hash]
  }
  index "sso_session_user_idx" {
    columns = [column.user_id]
  }
  foreign_key "sso_session_user_fk" {
    columns = [column.user_id]
    ref_columns = [table.sso_user.column.id]
    on_delete = CASCADE
  }
}

table "sso_consent" {
  schema = schema.public
  column "user_id" {
    type = uuid
    null = false
  }
  column "client_id" {
    type = text
    null = false
  }
  column "scopes" {
    type = text
    null = false
  }
  column "created_at" {
    type = timestamptz
    null = false
    default = sql("now()")
  }
  primary_key {
    columns = [column.user_id, column.client_id]
  }
}

table "sso_audit" {
  schema = schema.public
  column "id" {
    type = uuid
    null = false
    default = sql("gen_random_uuid()")
  }
  column "created_at" {
    type = timestamptz
    null = false
    default = sql("now()")
  }
  column "event" {
    type = text
    null = false
  }
  column "actor" {
    type = text
    null = true
  }
  column "client_id" {
    type = text
    null = true
  }
  column "ip" {
    type = text
    null = true
  }
  column "user_agent" {
    type = text
    null = true
  }
  column "details" {
    type = jsonb
    null = true
  }
  primary_key {
    columns = [column.id]
  }
}

# Таблицы fosite: единый набор колонок, различаются только назначением.
table "sso_auth_code" {
  schema = schema.public
  column "signature" {
    type = text
    null = false
  }
  column "request_id" {
    type = text
    null = false
  }
  column "client_id" {
    type = text
    null = false
  }
  column "subject" {
    type = text
    null = false
  }
  column "requested_scope" {
    type = sql("text[]")
    null = false
    default = sql("'{}'")
  }
  column "granted_scope" {
    type = sql("text[]")
    null = false
    default = sql("'{}'")
  }
  column "audience" {
    type = sql("text[]")
    null = false
    default = sql("'{}'")
  }
  column "form" {
    type = jsonb
    null = false
    default = sql("'{}'::jsonb")
  }
  column "session" {
    type = jsonb
    null = false
  }
  column "expires_at" {
    type = timestamptz
    null = false
  }
  column "invalidated" {
    type = boolean
    null = false
    default = false
  }
  column "created_at" {
    type = timestamptz
    null = false
    default = sql("now()")
  }
  primary_key {
    columns = [column.signature]
  }
  index "sso_auth_code_request_idx" {
    columns = [column.request_id]
  }
}

table "sso_access_token" {
  schema = schema.public
  column "signature" {
    type = text
    null = false
  }
  column "request_id" {
    type = text
    null = false
  }
  column "client_id" {
    type = text
    null = false
  }
  column "subject" {
    type = text
    null = false
  }
  column "requested_scope" {
    type = sql("text[]")
    null = false
    default = sql("'{}'")
  }
  column "granted_scope" {
    type = sql("text[]")
    null = false
    default = sql("'{}'")
  }
  column "audience" {
    type = sql("text[]")
    null = false
    default = sql("'{}'")
  }
  column "form" {
    type = jsonb
    null = false
    default = sql("'{}'::jsonb")
  }
  column "session" {
    type = jsonb
    null = false
  }
  column "expires_at" {
    type = timestamptz
    null = false
  }
  column "invalidated" {
    type = boolean
    null = false
    default = false
  }
  column "created_at" {
    type = timestamptz
    null = false
    default = sql("now()")
  }
  primary_key {
    columns = [column.signature]
  }
  index "sso_access_token_request_idx" {
    columns = [column.request_id]
  }
  index "sso_access_token_expires_idx" {
    columns = [column.expires_at]
  }
}

table "sso_refresh_token" {
  schema = schema.public
  column "signature" {
    type = text
    null = false
  }
  column "request_id" {
    type = text
    null = false
  }
  column "client_id" {
    type = text
    null = false
  }
  column "subject" {
    type = text
    null = false
  }
  column "requested_scope" {
    type = sql("text[]")
    null = false
    default = sql("'{}'")
  }
  column "granted_scope" {
    type = sql("text[]")
    null = false
    default = sql("'{}'")
  }
  column "audience" {
    type = sql("text[]")
    null = false
    default = sql("'{}'")
  }
  column "form" {
    type = jsonb
    null = false
    default = sql("'{}'::jsonb")
  }
  column "session" {
    type = jsonb
    null = false
  }
  column "expires_at" {
    type = timestamptz
    null = false
  }
  column "invalidated" {
    type = boolean
    null = false
    default = false
  }
  column "created_at" {
    type = timestamptz
    null = false
    default = sql("now()")
  }
  primary_key {
    columns = [column.signature]
  }
  index "sso_refresh_token_request_idx" {
    columns = [column.request_id]
  }
}

table "sso_pkce" {
  schema = schema.public
  column "signature" {
    type = text
    null = false
  }
  column "request_id" {
    type = text
    null = false
  }
  column "client_id" {
    type = text
    null = false
  }
  column "subject" {
    type = text
    null = false
    default = ""
  }
  column "requested_scope" {
    type = sql("text[]")
    null = false
    default = sql("'{}'")
  }
  column "granted_scope" {
    type = sql("text[]")
    null = false
    default = sql("'{}'")
  }
  column "audience" {
    type = sql("text[]")
    null = false
    default = sql("'{}'")
  }
  column "form" {
    type = jsonb
    null = false
    default = sql("'{}'::jsonb")
  }
  column "session" {
    type = jsonb
    null = false
  }
  column "expires_at" {
    type = timestamptz
    null = false
  }
  column "invalidated" {
    type = boolean
    null = false
    default = false
  }
  column "created_at" {
    type = timestamptz
    null = false
    default = sql("now()")
  }
  primary_key {
    columns = [column.signature]
  }
}

table "sso_oidc_request" {
  schema = schema.public
  column "authorize_code" {
    type = text
    null = false
  }
  column "request_id" {
    type = text
    null = false
  }
  column "client_id" {
    type = text
    null = false
  }
  column "subject" {
    type = text
    null = false
    default = ""
  }
  column "requested_scope" {
    type = sql("text[]")
    null = false
    default = sql("'{}'")
  }
  column "granted_scope" {
    type = sql("text[]")
    null = false
    default = sql("'{}'")
  }
  column "audience" {
    type = sql("text[]")
    null = false
    default = sql("'{}'")
  }
  column "form" {
    type = jsonb
    null = false
    default = sql("'{}'::jsonb")
  }
  column "session" {
    type = jsonb
    null = false
  }
  column "expires_at" {
    type = timestamptz
    null = false
  }
  column "invalidated" {
    type = boolean
    null = false
    default = false
  }
  column "created_at" {
    type = timestamptz
    null = false
    default = sql("now()")
  }
  primary_key {
    columns = [column.authorize_code]
  }
}
