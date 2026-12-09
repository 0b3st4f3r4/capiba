{{- define "capiba-backup.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "capiba-backup.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "capiba-backup.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "capiba-backup.labels" -}}
helm.sh/chart: {{ include "capiba-backup.chart" . }}
app.kubernetes.io/name: {{ include "capiba-backup.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: capiba
app.kubernetes.io/component: backup-audit
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "capiba-backup.apiServiceName" -}}
{{- if .Values.apiServiceName -}}
{{- .Values.apiServiceName -}}
{{- else -}}
{{- printf "%s-capiba-api" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "capiba-backup.image" -}}
{{- $global := .Values.global | default dict -}}
{{- $img := $global.image | default dict -}}
{{- $repo := $img.repository | default "capiba" -}}
{{- $tag := $img.tag | default .Chart.AppVersion -}}
{{- printf "%s:%s" $repo $tag -}}
{{- end -}}

{{- define "capiba-backup.pullPolicy" -}}
{{- $global := .Values.global | default dict -}}
{{- $img := $global.image | default dict -}}
{{- $img.pullPolicy | default "IfNotPresent" -}}
{{- end -}}

{{- define "capiba-backup.secretName" -}}
{{- $global := .Values.global | default dict -}}
{{- $sec := $global.secrets | default dict -}}
{{- if $sec.existingSecret -}}
{{- $sec.existingSecret -}}
{{- else -}}
{{- printf "%s-secrets" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "capiba-backup.litestreamConfigName" -}}
{{- printf "%s-litestream" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
