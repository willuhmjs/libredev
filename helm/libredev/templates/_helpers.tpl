{{/*
Expand the name of the chart.
*/}}
{{- define "libredev.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "libredev.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/* Chart name and version label values. */}}
{{- define "libredev.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/* Common labels. */}}
{{- define "libredev.labels" -}}
helm.sh/chart: {{ include "libredev.chart" . }}
{{ include "libredev.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: libredev
{{- end }}

{{/* Selector labels (stable across upgrades; do not add version data here). */}}
{{- define "libredev.selectorLabels" -}}
app.kubernetes.io/name: {{ include "libredev.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/* Server component labels for pod-scoped resources. */}}
{{- define "libredev.serverLabels" -}}
app.kubernetes.io/component: server
{{- end }}

{{/* Service account name. */}}
{{- define "libredev.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "libredev.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/* Image reference: a digest takes precedence over the tag. */}}
{{- define "libredev.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- $tag := default .Chart.AppVersion .Values.image.tag }}
{{- printf "%s:%s" .Values.image.repository $tag }}
{{- end }}
{{- end }}

{{/* Bundled PostgreSQL image reference. */}}
{{- define "libredev.postgresqlImage" -}}
{{- if .Values.postgresql.image.digest }}
{{- printf "%s@%s" .Values.postgresql.image.repository .Values.postgresql.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.postgresql.image.repository .Values.postgresql.image.tag }}
{{- end }}
{{- end }}

{{/* Name of the Secret holding the full PostgreSQL URL. */}}
{{- define "libredev.postgresSecret" -}}
{{- if .Values.postgresql.enabled }}
{{- if .Values.postgresql.auth.existingSecret }}
{{- .Values.postgresql.auth.existingSecret }}
{{- else }}
{{- printf "%s-postgresql" (include "libredev.fullname" .) }}
{{- end }}
{{- else }}
{{- if .Values.postgres.existingSecret }}
{{- .Values.postgres.existingSecret }}
{{- else }}
{{- printf "%s-config" (include "libredev.fullname" .) }}
{{- end }}
{{- end }}
{{- end }}

{{/* Key containing the full PostgreSQL URL in the selected Secret. */}}
{{- define "libredev.postgresSecretKey" -}}
{{- if .Values.postgresql.enabled }}
{{- if .Values.postgresql.auth.existingSecret }}
{{- .Values.postgresql.auth.existingSecretUrlKey }}
{{- else }}
{{- "postgres-url" }}
{{- end }}
{{- else }}
{{- .Values.postgres.existingSecretKey }}
{{- end }}
{{- end }}

{{/* PostgreSQL env var for server and migration containers. */}}
{{- define "libredev.postgresEnv" -}}
- name: LIBREDEV_PG_CONNECTION_URL
  valueFrom:
    secretKeyRef:
      name: {{ include "libredev.postgresSecret" . }}
      key: {{ include "libredev.postgresSecretKey" . | quote }}
{{- end }}

{{/*
Return the managed bundled database password. lookup preserves the password
across upgrades; randAlphaNum is used only when no password exists yet.
*/}}
{{- define "libredev.postgresqlPassword" -}}
{{- $password := .Values.postgresql.auth.password -}}
{{- if not $password -}}
{{- $secretName := printf "%s-postgresql" (include "libredev.fullname" .) -}}
{{- $existing := lookup "v1" "Secret" .Release.Namespace $secretName -}}
{{- if $existing -}}
{{- $encoded := get $existing.data "password" -}}
{{- if $encoded -}}
{{- $password = $encoded | b64dec -}}
{{- end -}}
{{- end -}}
{{- if not $password -}}
{{- $password = randAlphaNum 32 -}}
{{- end -}}
{{- end -}}
{{- $password -}}
{{- end }}

{{/*
Build namespaced workspace RBAC rules. The optional extraRules argument is
appended after the chart-wide extra rules.
*/}}
{{- define "libredev.rbacRules" -}}
{{- $root := .root -}}
{{- $workspacePerms := $root.Values.serviceAccount.workspacePerms -}}
{{- $enableDeployments := $root.Values.serviceAccount.enableDeployments -}}
{{- if hasKey . "workspacePerms" -}}
{{- $workspacePerms = .workspacePerms -}}
{{- end -}}
{{- if hasKey . "enableDeployments" -}}
{{- $enableDeployments = .enableDeployments -}}
{{- end -}}
{{- $rules := list -}}
{{- if $workspacePerms -}}
{{- $rules = append $rules (dict
  "apiGroups" (list "")
  "resources" (list "pods" "persistentvolumeclaims" "secrets" "services")
  "verbs" (list "get" "list" "watch" "create" "update" "patch" "delete")
) -}}
{{- end -}}
{{- if $enableDeployments -}}
{{- $rules = append $rules (dict
  "apiGroups" (list "apps")
  "resources" (list "deployments")
  "verbs" (list "get" "list" "watch" "create" "update" "patch" "delete")
) -}}
{{- end -}}
{{- range $root.Values.serviceAccount.extraRules -}}
{{- $rules = append $rules . -}}
{{- end -}}
{{- range .extraRules -}}
{{- $rules = append $rules . -}}
{{- end -}}
{{- toYaml $rules -}}
{{- end }}
