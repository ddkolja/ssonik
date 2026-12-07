schema "public" {}

table "sso_user" {
  schema = schema.public
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "subject" {
    null = false
    type = text
  }
  column "legacy_wp_id" {
    null = true
    type = bigint
  }
  column "email" {
    null = true
    type = text
  }
  column "email_verified" {
    null    = false
    type    = boolean
    default = false
  }
  column "email_required" {
    null    = false
    type    = boolean
    default = false
  }
  column "name" {
    null    = false
    type    = text
    default = ""
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  column "updated_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  column "deleted_at" {
    null = true
    type = timestamptz
  }
  primary_key {
    columns = [column.id]
  }
  index "sso_user_subject_key" {
    unique  = true
    columns = [column.subject]
  }
  index "sso_user_legacy_wp_id_key" {
    unique  = true
    columns = [column.legacy_wp_id]
  }
  index "sso_user_email_key" {
    unique  = true
    columns = [column.email]
  }
}

table "sso_identity" {
  schema = schema.public
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "user_id" {
    null = false
    type = bigint
  }
  column "provider" {
    null = false
    type = text
  }
  column "subject" {
    null = false
    type = text
  }
  column "email" {
    null = true
    type = text
  }
  column "email_verified" {
    null    = false
    type    = boolean
    default = false
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  column "last_login" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key {
    columns = [column.id]
  }
  index "sso_identity_provider_subject_key" {
    unique  = true
    columns = [column.provider, column.subject]
  }
  index "sso_identity_user_provider_key" {
    unique  = true
    columns = [column.user_id, column.provider]
  }
  foreign_key "sso_identity_user_fk" {
    columns     = [column.user_id]
    ref_columns = [table.sso_user.column.id]
    on_delete   = CASCADE
    on_update   = NO_ACTION
  }
}

table "sso_session" {
  schema = schema.public
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "token_hash" {
    null = false
    type = bytea
  }
  column "user_id" {
    null = false
    type = bigint
  }
  column "csrf" {
    null = false
    type = text
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  column "expires_at" {
    null = false
    type = timestamptz
  }
  primary_key {
    columns = [column.id]
  }
  index "sso_session_token_hash_key" {
    unique  = true
    columns = [column.token_hash]
  }
  index "sso_session_user_idx" {
    columns = [column.user_id]
  }
  foreign_key "sso_session_user_fk" {
    columns     = [column.user_id]
    ref_columns = [table.sso_user.column.id]
    on_delete   = CASCADE
    on_update   = NO_ACTION
  }
}

table "sso_login_token" {
  schema = schema.public
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "token_hash" {
    null = false
    type = bytea
  }
  column "email" {
    null = false
    type = text
  }
  column "user_id" {
    null = true
    type = bigint
  }
  column "expires_at" {
    null = false
    type = timestamptz
  }
  column "used_at" {
    null = true
    type = timestamptz
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key {
    columns = [column.id]
  }
  index "sso_login_token_token_hash_key" {
    unique  = true
    columns = [column.token_hash]
  }
  index "sso_login_token_user_idx" {
    columns = [column.user_id]
  }
  foreign_key "sso_login_token_user_fk" {
    columns     = [column.user_id]
    ref_columns = [table.sso_user.column.id]
    on_delete   = CASCADE
    on_update   = NO_ACTION
  }
}

table "sso_client" {
  schema = schema.public
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "client_id" {
    null = false
    type = text
  }
  column "name" {
    null    = false
    type    = text
    default = ""
  }
  column "hashed_secret" {
    null = false
    type = bytea
  }
  column "public" {
    null    = false
    type    = boolean
    default = false
  }
  column "grant_types" {
    null    = false
    type    = text
    default = "authorization_code"
  }
  column "response_types" {
    null    = false
    type    = text
    default = "code"
  }
  column "scopes" {
    null    = false
    type    = text
    default = "openid profile email offline_access"
  }
  column "audience" {
    null    = false
    type    = text
    default = ""
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key {
    columns = [column.id]
  }
  index "sso_client_client_id_key" {
    unique  = true
    columns = [column.client_id]
  }
}

table "sso_client_redirect" {
  schema = schema.public
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "client_id" {
    null = false
    type = text
  }
  column "uri" {
    null = false
    type = text
  }
  primary_key {
    columns = [column.id]
  }
  index "sso_client_redirect_client_id_uri_key" {
    unique  = true
    columns = [column.client_id, column.uri]
  }
  foreign_key "sso_client_redirect_client_fk" {
    columns     = [column.client_id]
    ref_columns = [table.sso_client.column.client_id]
    on_delete   = CASCADE
    on_update   = NO_ACTION
  }
}

table "sso_client_assertion" {
  schema = schema.public
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "jti" {
    null = false
    type = text
  }
  column "exp" {
    null = false
    type = timestamptz
  }
  primary_key {
    columns = [column.id]
  }
  index "sso_client_assertion_jti_key" {
    unique  = true
    columns = [column.jti]
  }
}

table "sso_consent" {
  schema = schema.public
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "user_id" {
    null = false
    type = bigint
  }
  column "client_id" {
    null = false
    type = text
  }
  column "scopes" {
    null = false
    type = text
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key {
    columns = [column.id]
  }
  index "sso_consent_user_id_client_id_key" {
    unique  = true
    columns = [column.user_id, column.client_id]
  }
  index "sso_consent_client_id_idx" {
    columns = [column.client_id]
  }
  foreign_key "sso_consent_user_fk" {
    columns     = [column.user_id]
    ref_columns = [table.sso_user.column.id]
    on_delete   = CASCADE
    on_update   = NO_ACTION
  }
  foreign_key "sso_consent_client_fk" {
    columns     = [column.client_id]
    ref_columns = [table.sso_client.column.client_id]
    on_delete   = CASCADE
    on_update   = NO_ACTION
  }
}

table "sso_auth_code" {
  schema = schema.public
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "signature" {
    null = false
    type = text
  }
  column "request_id" {
    null = false
    type = text
  }
  column "client_id" {
    null = false
    type = text
  }
  column "subject" {
    null = false
    type = text
  }
  column "requested_scope" {
    null    = false
    type    = sql("text[]")
    default = "{}"
  }
  column "granted_scope" {
    null    = false
    type    = sql("text[]")
    default = "{}"
  }
  column "audience" {
    null    = false
    type    = sql("text[]")
    default = "{}"
  }
  column "form" {
    null    = false
    type    = jsonb
    default = "{}"
  }
  column "session" {
    null = false
    type = jsonb
  }
  column "expires_at" {
    null = false
    type = timestamptz
  }
  column "invalidated" {
    null    = false
    type    = boolean
    default = false
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key {
    columns = [column.id]
  }
  index "sso_auth_code_signature_key" {
    unique  = true
    columns = [column.signature]
  }
  index "sso_auth_code_client_id_idx" {
    columns = [column.client_id]
  }
  foreign_key "sso_auth_code_client_fk" {
    columns     = [column.client_id]
    ref_columns = [table.sso_client.column.client_id]
    on_delete   = CASCADE
    on_update   = NO_ACTION
  }
}

table "sso_access_token" {
  schema = schema.public
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "signature" {
    null = false
    type = text
  }
  column "request_id" {
    null = false
    type = text
  }
  column "client_id" {
    null = false
    type = text
  }
  column "subject" {
    null = false
    type = text
  }
  column "requested_scope" {
    null    = false
    type    = sql("text[]")
    default = "{}"
  }
  column "granted_scope" {
    null    = false
    type    = sql("text[]")
    default = "{}"
  }
  column "audience" {
    null    = false
    type    = sql("text[]")
    default = "{}"
  }
  column "form" {
    null    = false
    type    = jsonb
    default = "{}"
  }
  column "session" {
    null = false
    type = jsonb
  }
  column "expires_at" {
    null = false
    type = timestamptz
  }
  column "invalidated" {
    null    = false
    type    = boolean
    default = false
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key {
    columns = [column.id]
  }
  index "sso_access_token_signature_key" {
    unique  = true
    columns = [column.signature]
  }
  index "sso_access_token_request_idx" {
    columns = [column.request_id]
  }
  index "sso_access_token_client_id_idx" {
    columns = [column.client_id]
  }
  foreign_key "sso_access_token_client_fk" {
    columns     = [column.client_id]
    ref_columns = [table.sso_client.column.client_id]
    on_delete   = CASCADE
    on_update   = NO_ACTION
  }
}

table "sso_refresh_token" {
  schema = schema.public
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "signature" {
    null = false
    type = text
  }
  column "request_id" {
    null = false
    type = text
  }
  column "client_id" {
    null = false
    type = text
  }
  column "subject" {
    null = false
    type = text
  }
  column "requested_scope" {
    null    = false
    type    = sql("text[]")
    default = "{}"
  }
  column "granted_scope" {
    null    = false
    type    = sql("text[]")
    default = "{}"
  }
  column "audience" {
    null    = false
    type    = sql("text[]")
    default = "{}"
  }
  column "form" {
    null    = false
    type    = jsonb
    default = "{}"
  }
  column "session" {
    null = false
    type = jsonb
  }
  column "expires_at" {
    null = false
    type = timestamptz
  }
  column "invalidated" {
    null    = false
    type    = boolean
    default = false
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key {
    columns = [column.id]
  }
  index "sso_refresh_token_signature_key" {
    unique  = true
    columns = [column.signature]
  }
  index "sso_refresh_token_request_idx" {
    columns = [column.request_id]
  }
  index "sso_refresh_token_client_id_idx" {
    columns = [column.client_id]
  }
  foreign_key "sso_refresh_token_client_fk" {
    columns     = [column.client_id]
    ref_columns = [table.sso_client.column.client_id]
    on_delete   = CASCADE
    on_update   = NO_ACTION
  }
}

table "sso_pkce" {
  schema = schema.public
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "signature" {
    null = false
    type = text
  }
  column "request_id" {
    null = false
    type = text
  }
  column "client_id" {
    null = false
    type = text
  }
  column "subject" {
    null    = false
    type    = text
    default = ""
  }
  column "requested_scope" {
    null    = false
    type    = sql("text[]")
    default = "{}"
  }
  column "granted_scope" {
    null    = false
    type    = sql("text[]")
    default = "{}"
  }
  column "audience" {
    null    = false
    type    = sql("text[]")
    default = "{}"
  }
  column "form" {
    null    = false
    type    = jsonb
    default = "{}"
  }
  column "session" {
    null = false
    type = jsonb
  }
  column "expires_at" {
    null = false
    type = timestamptz
  }
  column "invalidated" {
    null    = false
    type    = boolean
    default = false
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key {
    columns = [column.id]
  }
  index "sso_pkce_signature_key" {
    unique  = true
    columns = [column.signature]
  }
  index "sso_pkce_client_id_idx" {
    columns = [column.client_id]
  }
  foreign_key "sso_pkce_client_fk" {
    columns     = [column.client_id]
    ref_columns = [table.sso_client.column.client_id]
    on_delete   = CASCADE
    on_update   = NO_ACTION
  }
}

table "sso_oidc_request" {
  schema = schema.public
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "authorize_code" {
    null = false
    type = text
  }
  column "request_id" {
    null = false
    type = text
  }
  column "client_id" {
    null = false
    type = text
  }
  column "subject" {
    null    = false
    type    = text
    default = ""
  }
  column "requested_scope" {
    null    = false
    type    = sql("text[]")
    default = "{}"
  }
  column "granted_scope" {
    null    = false
    type    = sql("text[]")
    default = "{}"
  }
  column "audience" {
    null    = false
    type    = sql("text[]")
    default = "{}"
  }
  column "form" {
    null    = false
    type    = jsonb
    default = "{}"
  }
  column "session" {
    null = false
    type = jsonb
  }
  column "expires_at" {
    null = false
    type = timestamptz
  }
  column "invalidated" {
    null    = false
    type    = boolean
    default = false
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key {
    columns = [column.id]
  }
  index "sso_oidc_request_authorize_code_key" {
    unique  = true
    columns = [column.authorize_code]
  }
  index "sso_oidc_request_client_id_idx" {
    columns = [column.client_id]
  }
  foreign_key "sso_oidc_request_client_fk" {
    columns     = [column.client_id]
    ref_columns = [table.sso_client.column.client_id]
    on_delete   = CASCADE
    on_update   = NO_ACTION
  }
}

table "sso_audit" {
  schema = schema.public
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  column "event" {
    null = false
    type = text
  }
  column "actor_id" {
    null = true
    type = bigint
  }
  column "client_id" {
    null = true
    type = text
  }
  column "ip" {
    null = true
    type = text
  }
  column "user_agent" {
    null = true
    type = text
  }
  column "details" {
    null = true
    type = jsonb
  }
  primary_key {
    columns = [column.id]
  }
  index "sso_audit_created_idx" {
    columns = [column.created_at]
  }
  index "sso_audit_actor_idx" {
    columns = [column.actor_id]
  }
  index "sso_audit_client_id_idx" {
    columns = [column.client_id]
  }
  foreign_key "sso_audit_actor_fk" {
    columns     = [column.actor_id]
    ref_columns = [table.sso_user.column.id]
    on_delete   = SET_NULL
    on_update   = NO_ACTION
  }
  foreign_key "sso_audit_client_fk" {
    columns     = [column.client_id]
    ref_columns = [table.sso_client.column.client_id]
    on_delete   = SET_NULL
    on_update   = NO_ACTION
  }
}
