{{- define "ripost-agent.name" -}}{{ .Release.Name }}{{- end -}}
{{- define "ripost-agent.labels" -}}
app.kubernetes.io/name: ripost-agent
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end -}}
{{- define "ripost-agent.selector" -}}
app.kubernetes.io/name: ripost-agent
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "ripost-agent.secret" -}}{{ .Values.ripost.existingSecret | default (printf "%s-token" .Release.Name) }}{{- end -}}
