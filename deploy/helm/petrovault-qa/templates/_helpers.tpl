{{/* vim: set filetype=mustache: */}}

{{- define "pv.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "pv.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 50 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "pv.name" .) | trunc 50 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "pv.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "pv.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: petrovault-qa
{{- end -}}

{{/* Selector labels for one component: (dict "ctx" $ "component" "api") */}}
{{- define "pv.selectorLabels" -}}
app.kubernetes.io/name: {{ include "pv.name" .ctx }}
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "pv.componentLabels" -}}
{{ include "pv.labels" .ctx }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "pv.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "pv.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
Digest-pinned image reference (SPEC 6.0): (dict "ctx" $ "image" .Values.api.image "name" "api")
Fails rendering unless the digest is sha256:<64 lowercase hex>; tags are never used.
*/}}
{{- define "pv.image" -}}
{{- $digest := .image.digest | default "" -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" $digest) -}}
{{- fail (printf "%s.image.digest must be sha256:<64 hex> (got %q); mutable tags are not allowed" .name $digest) -}}
{{- end -}}
{{- $registry := .ctx.Values.global.imageRegistry | default "" -}}
{{- if $registry -}}
{{- printf "%s/%s@%s" (trimSuffix "/" $registry) .image.repository $digest -}}
{{- else -}}
{{- printf "%s@%s" .image.repository $digest -}}
{{- end -}}
{{- end -}}

{{- define "pv.imagePullSecrets" -}}
{{- with .Values.global.imagePullSecrets }}
imagePullSecrets:
{{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/* Pod-level security context: chart defaults merged with a component override. */}}
{{- define "pv.podSecurityContext" -}}
{{- $base := deepCopy .ctx.Values.podSecurityContext -}}
{{- toYaml (mergeOverwrite $base (.override | default dict)) -}}
{{- end -}}

{{- define "pv.containerSecurityContext" -}}
{{- $base := deepCopy .ctx.Values.containerSecurityContext -}}
{{- toYaml (mergeOverwrite $base (.override | default dict)) -}}
{{- end -}}

{{- define "pv.host" -}}
{{- printf "%s-%s" (include "pv.fullname" .ctx) .service -}}
{{- end -}}

{{/* Guard rails for the production profile (SPEC 6.1.4: local-dev never in Helm). */}}
{{- define "pv.validate" -}}
{{- if ne .Values.global.profile "production" -}}
{{- fail "global.profile must be 'production' (local-dev is not permitted in Helm)" -}}
{{- end -}}
{{- if or (not .Values.postgresql.tls.enabled) (not .Values.redis.tls.enabled) (not .Values.minio.tls.enabled) -}}
{{- fail "TLS is mandatory for postgresql, redis and minio in the production profile" -}}
{{- end -}}
{{- end -}}

{{/*
Projected /run/secrets volume shared by api, worker and scheduler. File names match the
Compose stack so the *_FILE variables are identical in both deployments.
(dict "ctx" $ "role" "api"|"worker" "db" <secret> "redis" <secret> "minio" <secret> "verifier" <secret>)
*/}}
{{- define "pv.appCredentialsVolume" -}}
- name: credentials
  projected:
    defaultMode: 0440
    sources:
      - secret:
          name: {{ .db }}
          items: [{key: dsn, path: {{ printf "db_%s_dsn" .role }}}]
      - secret:
          name: {{ .redis }}
          items: [{key: url, path: {{ printf "redis_%s_url" .role }}}]
      - secret:
          name: {{ .minio }}
          items:
            - {key: access_key, path: {{ printf "minio_%s_access_key" .role }}}
            - {key: secret_key, path: {{ printf "minio_%s_secret_key" .role }}}
      - secret:
          name: {{ .verifier }}
          items:
            - {key: access_key, path: minio_verifier_access_key}
            - {key: secret_key, path: minio_verifier_secret_key}
      - secret:
          name: {{ .ctx.Values.signingKeys.checkpoint.secret }}
          items: [{key: private.pem, path: checkpoint_ed25519_key}]
      - secret:
          name: {{ .ctx.Values.signingKeys.export.secret }}
          items: [{key: private.pem, path: export_ed25519_key}]
- name: pki
  secret:
    secretName: {{ .ctx.Values.pki.caSecret }}
    defaultMode: 0444
    items: [{key: ca.crt, path: ca.crt}]
- name: jwks
  secret:
    secretName: {{ .ctx.Values.auth.trustedJwksSecret }}
    defaultMode: 0444
    items: [{key: trusted_jwks.json, path: trusted_jwks.json}]
{{- end -}}

{{- define "pv.appVolumeMounts" -}}
- {name: credentials, mountPath: /run/secrets, readOnly: true}
- {name: pki, mountPath: /run/pki, readOnly: true}
- {name: jwks, mountPath: /etc/petrovault/jwks, readOnly: true}
- {name: tmp, mountPath: /tmp}
{{- end -}}

{{/* Environment shared by api/worker/scheduler (role: "api" | "worker"). */}}
{{- define "pv.appEnv" -}}
- {name: PETROVAULT_PROFILE, value: production}
- {name: PV_PROCESS_ROLE, value: {{ .role }}}
- {name: PV_LOG_LEVEL, value: {{ .logLevel | default "INFO" | quote }}}
- {name: DATABASE_URL_FILE, value: {{ printf "/run/secrets/db_%s_dsn" .role }}}
- {name: REDIS_URL_FILE, value: {{ printf "/run/secrets/redis_%s_url" .role }}}
- {name: MINIO_ENDPOINT, value: {{ printf "https://%s:9000" (include "pv.host" (dict "ctx" .ctx "service" "minio")) }}}
- {name: MINIO_CA_FILE, value: /run/pki/ca.crt}
- {name: {{ printf "MINIO_%s_ACCESS_KEY_FILE" (upper .role) }}, value: {{ printf "/run/secrets/minio_%s_access_key" .role }}}
- {name: {{ printf "MINIO_%s_SECRET_KEY_FILE" (upper .role) }}, value: {{ printf "/run/secrets/minio_%s_secret_key" .role }}}
- {name: MINIO_VERIFIER_ACCESS_KEY_FILE, value: /run/secrets/minio_verifier_access_key}
- {name: MINIO_VERIFIER_SECRET_KEY_FILE, value: /run/secrets/minio_verifier_secret_key}
- {name: OAUTH_ISSUER, value: {{ .ctx.Values.auth.issuer | quote }}}
- {name: OAUTH_AUDIENCE, value: {{ .ctx.Values.auth.audience | quote }}}
- {name: OAUTH_TRUSTED_JWKS_PATH, value: /etc/petrovault/jwks/trusted_jwks.json}
- {name: PV_CHECKPOINT_KEY_FILE, value: /run/secrets/checkpoint_ed25519_key}
- {name: PV_CHECKPOINT_KEY_ID, value: {{ .ctx.Values.signingKeys.checkpoint.keyId | quote }}}
- {name: PV_EXPORT_KEY_FILE, value: /run/secrets/export_ed25519_key}
- {name: PV_EXPORT_KEY_ID, value: {{ .ctx.Values.signingKeys.export.keyId | quote }}}
- {name: CELERY_TASK_SERIALIZER, value: {{ .ctx.Values.celery.taskSerializer | quote }}}
- {name: CELERY_RESULT_SERIALIZER, value: {{ .ctx.Values.celery.resultSerializer | quote }}}
- {name: CELERY_ACCEPT_CONTENT, value: {{ .ctx.Values.celery.acceptContent | toJson | quote }}}
- {name: CELERY_ACKS_LATE, value: {{ .ctx.Values.celery.acksLate | quote }}}
- {name: PV_MAX_ATTEMPTS, value: {{ .ctx.Values.celery.maxRetries | quote }}}
{{- end -}}

{{/*
Start-up gate (SPEC 6.2, amendment A-T20): the pod's main container starts only once the
schema is at the exact Alembic head of this image and the MinIO bootstrap has completed.
Uses the pod's own least-privilege credentials (DB role SELECT on alembic_version; the
ledger-verifier MinIO identity, as /readyz does).
(dict "ctx" $ "image" .Values.api.image "name" "api" "role" "api" "logLevel" ...)
*/}}
{{- define "pv.bootstrapGate" -}}
- name: wait-for-bootstrap
  image: {{ include "pv.image" (dict "ctx" .ctx "image" .image "name" .name) }}
  imagePullPolicy: {{ .image.pullPolicy }}
  command: ["python", "-m", "backend.app.db.bootstrap_gate",
            "--timeout", {{ .ctx.Values.bootstrapGate.timeoutSeconds | quote }},
            "--interval", {{ .ctx.Values.bootstrapGate.intervalSeconds | quote }}]
  env:
    {{- include "pv.appEnv" (dict "ctx" .ctx "role" .role "logLevel" .logLevel) | nindent 4 }}
  volumeMounts:
    {{- include "pv.appVolumeMounts" .ctx | nindent 4 }}
  resources:
    {{- toYaml .ctx.Values.bootstrapGate.resources | nindent 4 }}
  securityContext:
    {{- include "pv.containerSecurityContext" (dict "ctx" .ctx) | nindent 4 }}
{{- end -}}

{{/* NetworkPolicy peer selector / DNS egress rule. */}}
{{- define "pv.np.peer" -}}
- podSelector:
    matchLabels:
      {{- include "pv.selectorLabels" (dict "ctx" .ctx "component" .component) | nindent 6 }}
{{- end -}}
{{- define "pv.np.dns" -}}
- to:
    - namespaceSelector:
        matchLabels:
          {{- toYaml .Values.networkPolicy.dnsNamespaceSelector | nindent 10 }}
  ports:
    - {protocol: UDP, port: 53}
    - {protocol: TCP, port: 53}
{{- end -}}
