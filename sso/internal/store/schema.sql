CREATE TABLE public.sso_access_token (
    signature text NOT NULL,
    request_id text NOT NULL,
    client_id text NOT NULL,
    subject text NOT NULL,
    requested_scope text[] DEFAULT '{}'::text[] NOT NULL,
    granted_scope text[] DEFAULT '{}'::text[] NOT NULL,
    audience text[] DEFAULT '{}'::text[] NOT NULL,
    form jsonb DEFAULT '{}'::jsonb NOT NULL,
    session jsonb NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    invalidated boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.sso_audit (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    event text NOT NULL,
    actor text,
    client_id text,
    ip text,
    user_agent text,
    details jsonb
);

CREATE TABLE public.sso_auth_code (
    signature text NOT NULL,
    request_id text NOT NULL,
    client_id text NOT NULL,
    subject text NOT NULL,
    requested_scope text[] DEFAULT '{}'::text[] NOT NULL,
    granted_scope text[] DEFAULT '{}'::text[] NOT NULL,
    audience text[] DEFAULT '{}'::text[] NOT NULL,
    form jsonb DEFAULT '{}'::jsonb NOT NULL,
    session jsonb NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    invalidated boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.sso_client (
    id text NOT NULL,
    name text DEFAULT ''::text NOT NULL,
    hashed_secret bytea NOT NULL,
    public boolean DEFAULT false NOT NULL,
    grant_types text DEFAULT 'authorization_code'::text NOT NULL,
    response_types text DEFAULT 'code'::text NOT NULL,
    scopes text DEFAULT 'openid profile email offline_access'::text NOT NULL,
    audience text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.sso_client_assertion (
    jti text NOT NULL,
    exp timestamp with time zone NOT NULL
);

CREATE TABLE public.sso_client_redirect (
    client_id text NOT NULL,
    uri text NOT NULL
);

CREATE TABLE public.sso_consent (
    user_id uuid NOT NULL,
    client_id text NOT NULL,
    scopes text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.sso_identity (
    provider text NOT NULL,
    subject text NOT NULL,
    user_id uuid NOT NULL,
    email text,
    email_verified boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_login timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.sso_login_token (
    token_hash bytea NOT NULL,
    email text NOT NULL,
    user_id uuid,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.sso_oidc_request (
    authorize_code text NOT NULL,
    request_id text NOT NULL,
    client_id text NOT NULL,
    subject text DEFAULT ''::text NOT NULL,
    requested_scope text[] DEFAULT '{}'::text[] NOT NULL,
    granted_scope text[] DEFAULT '{}'::text[] NOT NULL,
    audience text[] DEFAULT '{}'::text[] NOT NULL,
    form jsonb DEFAULT '{}'::jsonb NOT NULL,
    session jsonb NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    invalidated boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.sso_pkce (
    signature text NOT NULL,
    request_id text NOT NULL,
    client_id text NOT NULL,
    subject text DEFAULT ''::text NOT NULL,
    requested_scope text[] DEFAULT '{}'::text[] NOT NULL,
    granted_scope text[] DEFAULT '{}'::text[] NOT NULL,
    audience text[] DEFAULT '{}'::text[] NOT NULL,
    form jsonb DEFAULT '{}'::jsonb NOT NULL,
    session jsonb NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    invalidated boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.sso_refresh_token (
    signature text NOT NULL,
    request_id text NOT NULL,
    client_id text NOT NULL,
    subject text NOT NULL,
    requested_scope text[] DEFAULT '{}'::text[] NOT NULL,
    granted_scope text[] DEFAULT '{}'::text[] NOT NULL,
    audience text[] DEFAULT '{}'::text[] NOT NULL,
    form jsonb DEFAULT '{}'::jsonb NOT NULL,
    session jsonb NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    invalidated boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.sso_session (
    token_hash bytea NOT NULL,
    user_id uuid NOT NULL,
    csrf text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL
);

CREATE TABLE public.sso_user (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    legacy_wp_id bigint,
    email text,
    email_verified boolean DEFAULT false NOT NULL,
    email_required boolean DEFAULT false NOT NULL,
    name text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone
);

ALTER TABLE ONLY public.sso_access_token
    ADD CONSTRAINT sso_access_token_pkey PRIMARY KEY (signature);

ALTER TABLE ONLY public.sso_audit
    ADD CONSTRAINT sso_audit_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.sso_auth_code
    ADD CONSTRAINT sso_auth_code_pkey PRIMARY KEY (signature);

ALTER TABLE ONLY public.sso_client_assertion
    ADD CONSTRAINT sso_client_assertion_pkey PRIMARY KEY (jti);

ALTER TABLE ONLY public.sso_client
    ADD CONSTRAINT sso_client_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.sso_client_redirect
    ADD CONSTRAINT sso_client_redirect_pkey PRIMARY KEY (client_id, uri);

ALTER TABLE ONLY public.sso_consent
    ADD CONSTRAINT sso_consent_pkey PRIMARY KEY (user_id, client_id);

ALTER TABLE ONLY public.sso_identity
    ADD CONSTRAINT sso_identity_pkey PRIMARY KEY (provider, subject);

ALTER TABLE ONLY public.sso_login_token
    ADD CONSTRAINT sso_login_token_pkey PRIMARY KEY (token_hash);

ALTER TABLE ONLY public.sso_oidc_request
    ADD CONSTRAINT sso_oidc_request_pkey PRIMARY KEY (authorize_code);

ALTER TABLE ONLY public.sso_pkce
    ADD CONSTRAINT sso_pkce_pkey PRIMARY KEY (signature);

ALTER TABLE ONLY public.sso_refresh_token
    ADD CONSTRAINT sso_refresh_token_pkey PRIMARY KEY (signature);

ALTER TABLE ONLY public.sso_session
    ADD CONSTRAINT sso_session_pkey PRIMARY KEY (token_hash);

ALTER TABLE ONLY public.sso_user
    ADD CONSTRAINT sso_user_pkey PRIMARY KEY (id);

CREATE INDEX sso_access_token_expires_idx ON public.sso_access_token USING btree (expires_at);

CREATE INDEX sso_access_token_request_idx ON public.sso_access_token USING btree (request_id);

CREATE INDEX sso_auth_code_request_idx ON public.sso_auth_code USING btree (request_id);

CREATE INDEX sso_identity_email_idx ON public.sso_identity USING btree (email);

CREATE UNIQUE INDEX sso_identity_user_provider_key ON public.sso_identity USING btree (user_id, provider);

CREATE INDEX sso_refresh_token_request_idx ON public.sso_refresh_token USING btree (request_id);

CREATE INDEX sso_session_user_idx ON public.sso_session USING btree (user_id);

CREATE UNIQUE INDEX sso_user_email_key ON public.sso_user USING btree (email);

CREATE UNIQUE INDEX sso_user_legacy_wp_id_key ON public.sso_user USING btree (legacy_wp_id);

ALTER TABLE ONLY public.sso_client_redirect
    ADD CONSTRAINT sso_client_redirect_client_fk FOREIGN KEY (client_id) REFERENCES public.sso_client(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.sso_identity
    ADD CONSTRAINT sso_identity_user_fk FOREIGN KEY (user_id) REFERENCES public.sso_user(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.sso_session
    ADD CONSTRAINT sso_session_user_fk FOREIGN KEY (user_id) REFERENCES public.sso_user(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.sso_login_token
    ADD CONSTRAINT sso_login_token_user_fk FOREIGN KEY (user_id) REFERENCES public.sso_user(id) ON DELETE CASCADE;

