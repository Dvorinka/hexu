{{- define "hexu.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- define "hexu.fullname" -}}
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
{{- define "hexu.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- define "hexu.labels" -}}
app.kubernetes.io/name: {{ include "hexu.name" . }}
helm.sh/chart: {{ include "hexu.chart" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
{{- define "hexu.selectorLabels" -}}
app.kubernetes.io/name: {{ include "hexu.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
{{- define "hexu.apiImage" -}}
{{- $repo := .repo | default .root.Values.image.repository | default (printf "%s-api" .root.Values.image.repository) }}
{{- $tag := .tag | default .root.Values.image.tag | default .root.Chart.AppVersion }}
{{- printf "%s:%s" $repo $tag }}
{{- end }}
{{- define "hexu.databaseURL" -}}
{{- if .Values.postgresql.url }}
{{- .Values.postgresql.url }}
{{- else }}
{{- printf "postgres://%s:%s@%s:%d/%s?sslmode=disable" .Values.postgresql.username .Values.postgresql.password .Values.postgresql.host .Values.postgresql.port .Values.postgresql.database }}
{{- end }}
{{- end }}
{{- define "hexu.secretName" -}}
{{- if .Values.postgresql.existingSecret }}
{{- .Values.postgresql.existingSecret }}
{{- else }}
{{- printf "%s-secret" (include "hexu.fullname" .) }}
{{- end }}
{{- end }}
{{- define "hexu.workerImage" -}}
{{- /* Per-worker image: <repo>-<suffix> unless worker image.repo set. */}}
{{- $repo := .repo | default "" }}
{{- if not $repo }}
{{- $base := .root.Values.image.repository }}
{{- $repo = printf "%s-%s" $base .suffix }}
{{- end }}
{{- $tag := .tag | default .root.Values.image.tag | default .root.Chart.AppVersion }}
{{- printf "%s:%s" $repo $tag }}
{{- end }}
{{- define "hexu.envFromMap" -}}
{{- range $k, $v := . }}
- name: {{ $k }}
  value: {{ $v | quote }}
{{- end }}
{{- end }}
