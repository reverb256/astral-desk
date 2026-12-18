-- Ciphertext-only record store. No personal plaintext columns exist.
-- Key wrapping defaults to hybrid post-quantum ML-KEM-768+X25519 where
-- Astral controls the protocol. Classical-only, post-quantum-only, and
-- unknown wrapping identifiers are rejected by the check below under
-- the hybrid-required default. No personal information in schema,
-- logs, or backups. The passkey root itself remains classical; no
-- quantum-proof claim.
create table holders (
  pseudonym text primary key,
  epoch integer not null default 1,
  created_at timestamptz not null default now()
);
create table records (
  record_id uuid primary key,
  holder_pseudonym text not null references holders(pseudonym),
  data_class text not null check (data_class in ('workflow','personal','regulated')),
  ciphertext bytea not null,
  nonce bytea not null,
  blind_indexes jsonb not null default '{}',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table wrapped_keys (
  record_id uuid not null references records(record_id),
  holder_pseudonym text not null,
  wrapped_key bytea not null,
  kem_alg text not null default 'ML-KEM-768+X25519'
    check (kem_alg in ('ML-KEM-768+X25519', 'ML-KEM-1024+X25519')),
  primary key (record_id, holder_pseudonym)
);
create table consent_ledger (
  id uuid primary key,
  holder_pseudonym text not null,
  purpose text not null,
  basis text not null,
  source text not null,
  wording_hash text not null,
  granted_at timestamptz not null,
  revoked_at timestamptz
);
create table suppression (
  blind_index text primary key,
  reason text not null,
  created_at timestamptz not null default now()
);
create table audit_chain (
  seq bigserial primary key,
  actor_role text not null,
  scope text not null,
  record_pseudonym text,
  action text not null,
  result text not null,
  prev_hash text not null,
  entry_hash text not null,
  created_at timestamptz not null default now()
);
create table tombstones (
  record_hash text primary key,
  deleted_at timestamptz not null default now()
);
