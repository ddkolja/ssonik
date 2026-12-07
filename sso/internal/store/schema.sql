CREATE TABLE "public"."sso_client" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "client_id" text NOT NULL,
  "name" text NOT NULL DEFAULT '',
  "hashed_secret" bytea NOT NULL,
  "public" boolean NOT NULL DEFAULT false,
  "grant_types" text NOT NULL DEFAULT 'authorization_code',
  "response_types" text NOT NULL DEFAULT 'code',
  "scopes" text NOT NULL DEFAULT 'openid profile email offline_access',
  "audience" text NOT NULL DEFAULT '',
  "created_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("id")
);
-- Create index "sso_client_client_id_key" to table: "sso_client"
CREATE UNIQUE INDEX "sso_client_client_id_key" ON "public"."sso_client" ("client_id");
-- Create "sso_client_assertion" table
CREATE TABLE "public"."sso_client_assertion" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "jti" text NOT NULL,
  "exp" timestamptz NOT NULL,
  PRIMARY KEY ("id")
);
-- Create index "sso_client_assertion_jti_key" to table: "sso_client_assertion"
CREATE UNIQUE INDEX "sso_client_assertion_jti_key" ON "public"."sso_client_assertion" ("jti");
-- Create "sso_access_token" table
CREATE TABLE "public"."sso_access_token" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "signature" text NOT NULL,
  "request_id" text NOT NULL,
  "client_id" text NOT NULL,
  "subject" text NOT NULL,
  "requested_scope" text[] NOT NULL DEFAULT '{}',
  "granted_scope" text[] NOT NULL DEFAULT '{}',
  "audience" text[] NOT NULL DEFAULT '{}',
  "form" jsonb NOT NULL DEFAULT '{}',
  "session" jsonb NOT NULL,
  "expires_at" timestamptz NOT NULL,
  "invalidated" boolean NOT NULL DEFAULT false,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("id"),
  CONSTRAINT "sso_access_token_client_fk" FOREIGN KEY ("client_id") REFERENCES "public"."sso_client" ("client_id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "sso_access_token_client_id_idx" to table: "sso_access_token"
CREATE INDEX "sso_access_token_client_id_idx" ON "public"."sso_access_token" ("client_id");
-- Create index "sso_access_token_request_idx" to table: "sso_access_token"
CREATE INDEX "sso_access_token_request_idx" ON "public"."sso_access_token" ("request_id");
-- Create index "sso_access_token_signature_key" to table: "sso_access_token"
CREATE UNIQUE INDEX "sso_access_token_signature_key" ON "public"."sso_access_token" ("signature");
-- Create "sso_user" table
CREATE TABLE "public"."sso_user" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "subject" text NOT NULL,
  "legacy_wp_id" bigint NULL,
  "email" text NULL,
  "email_verified" boolean NOT NULL DEFAULT false,
  "email_required" boolean NOT NULL DEFAULT false,
  "name" text NOT NULL DEFAULT '',
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "deleted_at" timestamptz NULL,
  PRIMARY KEY ("id")
);
-- Create index "sso_user_email_key" to table: "sso_user"
CREATE UNIQUE INDEX "sso_user_email_key" ON "public"."sso_user" ("email");
-- Create index "sso_user_legacy_wp_id_key" to table: "sso_user"
CREATE UNIQUE INDEX "sso_user_legacy_wp_id_key" ON "public"."sso_user" ("legacy_wp_id");
-- Create index "sso_user_subject_key" to table: "sso_user"
CREATE UNIQUE INDEX "sso_user_subject_key" ON "public"."sso_user" ("subject");
-- Create "sso_audit" table
CREATE TABLE "public"."sso_audit" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "event" text NOT NULL,
  "actor_id" bigint NULL,
  "client_id" text NULL,
  "ip" text NULL,
  "user_agent" text NULL,
  "details" jsonb NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "sso_audit_actor_fk" FOREIGN KEY ("actor_id") REFERENCES "public"."sso_user" ("id") ON UPDATE NO ACTION ON DELETE SET NULL,
  CONSTRAINT "sso_audit_client_fk" FOREIGN KEY ("client_id") REFERENCES "public"."sso_client" ("client_id") ON UPDATE NO ACTION ON DELETE SET NULL
);
-- Create index "sso_audit_actor_idx" to table: "sso_audit"
CREATE INDEX "sso_audit_actor_idx" ON "public"."sso_audit" ("actor_id");
-- Create index "sso_audit_client_id_idx" to table: "sso_audit"
CREATE INDEX "sso_audit_client_id_idx" ON "public"."sso_audit" ("client_id");
-- Create index "sso_audit_created_idx" to table: "sso_audit"
CREATE INDEX "sso_audit_created_idx" ON "public"."sso_audit" ("created_at");
-- Create "sso_auth_code" table
CREATE TABLE "public"."sso_auth_code" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "signature" text NOT NULL,
  "request_id" text NOT NULL,
  "client_id" text NOT NULL,
  "subject" text NOT NULL,
  "requested_scope" text[] NOT NULL DEFAULT '{}',
  "granted_scope" text[] NOT NULL DEFAULT '{}',
  "audience" text[] NOT NULL DEFAULT '{}',
  "form" jsonb NOT NULL DEFAULT '{}',
  "session" jsonb NOT NULL,
  "expires_at" timestamptz NOT NULL,
  "invalidated" boolean NOT NULL DEFAULT false,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("id"),
  CONSTRAINT "sso_auth_code_client_fk" FOREIGN KEY ("client_id") REFERENCES "public"."sso_client" ("client_id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "sso_auth_code_client_id_idx" to table: "sso_auth_code"
CREATE INDEX "sso_auth_code_client_id_idx" ON "public"."sso_auth_code" ("client_id");
-- Create index "sso_auth_code_signature_key" to table: "sso_auth_code"
CREATE UNIQUE INDEX "sso_auth_code_signature_key" ON "public"."sso_auth_code" ("signature");
-- Create "sso_client_redirect" table
CREATE TABLE "public"."sso_client_redirect" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "client_id" text NOT NULL,
  "uri" text NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "sso_client_redirect_client_fk" FOREIGN KEY ("client_id") REFERENCES "public"."sso_client" ("client_id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "sso_client_redirect_client_id_uri_key" to table: "sso_client_redirect"
CREATE UNIQUE INDEX "sso_client_redirect_client_id_uri_key" ON "public"."sso_client_redirect" ("client_id", "uri");
-- Create "sso_consent" table
CREATE TABLE "public"."sso_consent" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "user_id" bigint NOT NULL,
  "client_id" text NOT NULL,
  "scopes" text NOT NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("id"),
  CONSTRAINT "sso_consent_client_fk" FOREIGN KEY ("client_id") REFERENCES "public"."sso_client" ("client_id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "sso_consent_user_fk" FOREIGN KEY ("user_id") REFERENCES "public"."sso_user" ("id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "sso_consent_client_id_idx" to table: "sso_consent"
CREATE INDEX "sso_consent_client_id_idx" ON "public"."sso_consent" ("client_id");
-- Create index "sso_consent_user_id_client_id_key" to table: "sso_consent"
CREATE UNIQUE INDEX "sso_consent_user_id_client_id_key" ON "public"."sso_consent" ("user_id", "client_id");
-- Create "sso_identity" table
CREATE TABLE "public"."sso_identity" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "user_id" bigint NOT NULL,
  "provider" text NOT NULL,
  "subject" text NOT NULL,
  "email" text NULL,
  "email_verified" boolean NOT NULL DEFAULT false,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "last_login" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("id"),
  CONSTRAINT "sso_identity_user_fk" FOREIGN KEY ("user_id") REFERENCES "public"."sso_user" ("id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "sso_identity_provider_subject_key" to table: "sso_identity"
CREATE UNIQUE INDEX "sso_identity_provider_subject_key" ON "public"."sso_identity" ("provider", "subject");
-- Create index "sso_identity_user_provider_key" to table: "sso_identity"
CREATE UNIQUE INDEX "sso_identity_user_provider_key" ON "public"."sso_identity" ("user_id", "provider");
-- Create "sso_login_token" table
CREATE TABLE "public"."sso_login_token" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "token_hash" bytea NOT NULL,
  "email" text NOT NULL,
  "user_id" bigint NULL,
  "expires_at" timestamptz NOT NULL,
  "used_at" timestamptz NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("id"),
  CONSTRAINT "sso_login_token_user_fk" FOREIGN KEY ("user_id") REFERENCES "public"."sso_user" ("id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "sso_login_token_token_hash_key" to table: "sso_login_token"
CREATE UNIQUE INDEX "sso_login_token_token_hash_key" ON "public"."sso_login_token" ("token_hash");
-- Create index "sso_login_token_user_idx" to table: "sso_login_token"
CREATE INDEX "sso_login_token_user_idx" ON "public"."sso_login_token" ("user_id");
-- Create "sso_oidc_request" table
CREATE TABLE "public"."sso_oidc_request" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "authorize_code" text NOT NULL,
  "request_id" text NOT NULL,
  "client_id" text NOT NULL,
  "subject" text NOT NULL DEFAULT '',
  "requested_scope" text[] NOT NULL DEFAULT '{}',
  "granted_scope" text[] NOT NULL DEFAULT '{}',
  "audience" text[] NOT NULL DEFAULT '{}',
  "form" jsonb NOT NULL DEFAULT '{}',
  "session" jsonb NOT NULL,
  "expires_at" timestamptz NOT NULL,
  "invalidated" boolean NOT NULL DEFAULT false,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("id"),
  CONSTRAINT "sso_oidc_request_client_fk" FOREIGN KEY ("client_id") REFERENCES "public"."sso_client" ("client_id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "sso_oidc_request_authorize_code_key" to table: "sso_oidc_request"
CREATE UNIQUE INDEX "sso_oidc_request_authorize_code_key" ON "public"."sso_oidc_request" ("authorize_code");
-- Create index "sso_oidc_request_client_id_idx" to table: "sso_oidc_request"
CREATE INDEX "sso_oidc_request_client_id_idx" ON "public"."sso_oidc_request" ("client_id");
-- Create "sso_pkce" table
CREATE TABLE "public"."sso_pkce" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "signature" text NOT NULL,
  "request_id" text NOT NULL,
  "client_id" text NOT NULL,
  "subject" text NOT NULL DEFAULT '',
  "requested_scope" text[] NOT NULL DEFAULT '{}',
  "granted_scope" text[] NOT NULL DEFAULT '{}',
  "audience" text[] NOT NULL DEFAULT '{}',
  "form" jsonb NOT NULL DEFAULT '{}',
  "session" jsonb NOT NULL,
  "expires_at" timestamptz NOT NULL,
  "invalidated" boolean NOT NULL DEFAULT false,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("id"),
  CONSTRAINT "sso_pkce_client_fk" FOREIGN KEY ("client_id") REFERENCES "public"."sso_client" ("client_id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "sso_pkce_client_id_idx" to table: "sso_pkce"
CREATE INDEX "sso_pkce_client_id_idx" ON "public"."sso_pkce" ("client_id");
-- Create index "sso_pkce_signature_key" to table: "sso_pkce"
CREATE UNIQUE INDEX "sso_pkce_signature_key" ON "public"."sso_pkce" ("signature");
-- Create "sso_refresh_token" table
CREATE TABLE "public"."sso_refresh_token" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "signature" text NOT NULL,
  "request_id" text NOT NULL,
  "client_id" text NOT NULL,
  "subject" text NOT NULL,
  "requested_scope" text[] NOT NULL DEFAULT '{}',
  "granted_scope" text[] NOT NULL DEFAULT '{}',
  "audience" text[] NOT NULL DEFAULT '{}',
  "form" jsonb NOT NULL DEFAULT '{}',
  "session" jsonb NOT NULL,
  "expires_at" timestamptz NOT NULL,
  "invalidated" boolean NOT NULL DEFAULT false,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ("id"),
  CONSTRAINT "sso_refresh_token_client_fk" FOREIGN KEY ("client_id") REFERENCES "public"."sso_client" ("client_id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "sso_refresh_token_client_id_idx" to table: "sso_refresh_token"
CREATE INDEX "sso_refresh_token_client_id_idx" ON "public"."sso_refresh_token" ("client_id");
-- Create index "sso_refresh_token_request_idx" to table: "sso_refresh_token"
CREATE INDEX "sso_refresh_token_request_idx" ON "public"."sso_refresh_token" ("request_id");
-- Create index "sso_refresh_token_signature_key" to table: "sso_refresh_token"
CREATE UNIQUE INDEX "sso_refresh_token_signature_key" ON "public"."sso_refresh_token" ("signature");
-- Create "sso_session" table
CREATE TABLE "public"."sso_session" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "token_hash" bytea NOT NULL,
  "user_id" bigint NOT NULL,
  "csrf" text NOT NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "expires_at" timestamptz NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "sso_session_user_fk" FOREIGN KEY ("user_id") REFERENCES "public"."sso_user" ("id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "sso_session_token_hash_key" to table: "sso_session"
CREATE UNIQUE INDEX "sso_session_token_hash_key" ON "public"."sso_session" ("token_hash");
-- Create index "sso_session_user_idx" to table: "sso_session"
CREATE INDEX "sso_session_user_idx" ON "public"."sso_session" ("user_id");
