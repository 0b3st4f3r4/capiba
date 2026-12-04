{{- define "capiba-etl.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "capiba-etl.fullname" -}}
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

{{- define "capiba-etl.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "capiba-etl.labels" -}}
helm.sh/chart: {{ include "capiba-etl.chart" . }}
app.kubernetes.io/name: {{ include "capiba-etl.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: capiba
app.kubernetes.io/component: etl
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "capiba-etl.pvcName" -}}
{{- $global := .Values.global | default dict -}}
{{- $pers := $global.persistence | default dict -}}
{{- if $pers.existingClaim -}}
{{- $pers.existingClaim -}}
{{- else -}}
{{- printf "%s-data" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "capiba-etl.secretName" -}}
{{- $global := .Values.global | default dict -}}
{{- $sec := $global.secrets | default dict -}}
{{- if $sec.existingSecret -}}
{{- $sec.existingSecret -}}
{{- else -}}
{{- printf "%s-secrets" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "capiba-etl.image" -}}
{{- $global := .Values.global | default dict -}}
{{- $img := $global.image | default dict -}}
{{- $repo := $img.repository | default "capiba" -}}
{{- $tag := $img.tag | default .Chart.AppVersion -}}
{{- printf "%s:%s" $repo $tag -}}
{{- end -}}

{{- define "capiba-etl.pullPolicy" -}}
{{- $global := .Values.global | default dict -}}
{{- $img := $global.image | default dict -}}
{{- $img.pullPolicy | default "IfNotPresent" -}}
{{- end -}}
