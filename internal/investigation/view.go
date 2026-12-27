package investigation

import (
	_ "embed"
	"html/template"
	"io"
)

//go:embed report.html
var page string
var view = template.Must(template.New("case").Funcs(template.FuncMap{"stopReason": stopReason}).Parse(page))

func stopReason(code string) string {
	switch code {
	case "parent_unavailable":
		return "The last observation has no verified parent lifetime identity."
	case "process_identity_unavailable":
		return "The trigger has no stable process identity."
	case "no_prior_observation":
		return "The snapshot has no earlier matching process observation."
	case "ambiguous_time":
		return "The capture timestamps cannot establish a unique order."
	case "inconsistent_history":
		return "The observed PID or process exit conflicts with the proposed relationship."
	case "cycle":
		return "A process lifetime appeared twice in the proposed chain."
	case "depth_limit":
		return "The chain reached the 64-observation limit."
	default:
		return "The relationship could not be verified."
	}
}

func WriteHTML(w io.Writer, c Case) error { return view.Execute(w, c) }
