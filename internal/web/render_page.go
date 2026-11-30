package web

import (
	"log/slog"
	"net/http"
)

type pageRenderSpec struct {
	templateName string
	partialName  string
	logLabel     string
	data         any
	partial      bool
}

func renderPageOrPartial(w http.ResponseWriter, r *http.Request, renderer *Renderer, logger *slog.Logger, spec pageRenderSpec) {
	if spec.partial {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := renderer.RenderPartial(w, spec.templateName, spec.partialName, spec.data); err != nil {
			logger.Error(spec.logLabel+": partial render failed", requestLogAttrs(r, "error", err)...)
			http.Error(w, "internal server error", http.StatusInternalServerError)
		}
		return
	}
	if err := renderer.Render(w, spec.templateName, spec.data); err != nil {
		logger.Error(spec.logLabel+": render failed", requestLogAttrs(r, "error", err)...)
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
}
