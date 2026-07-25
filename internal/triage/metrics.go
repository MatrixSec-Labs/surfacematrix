// SPDX-License-Identifier: Apache-2.0

package triage

import "math"

// Labels a measurement fixture carries.
const (
	LabelTruePositive  = "true_positive"
	LabelFalsePositive = "false_positive"
)

// DefaultThreshold is the confidence at or above which a finding would be
// hidden, if the operator asked for that. It is a reporting threshold here,
// not an action.
const DefaultThreshold = 0.8

// LabelledFinding is a finding whose real status is known, for measurement.
type LabelledFinding struct {
	DedupKey string
	Label    string
}

// IsFalsePositive reports whether this finding is known noise.
func (finding LabelledFinding) IsFalsePositive() bool {
	return finding.Label == LabelFalsePositive
}

// Metrics is how well a set of verdicts separates noise from exposures.
//
// The PRD asks for a measurable denoise rate. A rate on its own is easy to
// game — suppress everything and "noise" drops to zero — so the measurement
// always reports the number that makes the rate meaningful: how many real
// exposures the threshold would have hidden.
type Metrics struct {
	Total               int
	Judged              int
	Threshold           float64
	Suppressed          int
	CorrectlySuppressed int
	WronglySuppressed   int
	FalsePositives      int
}

// Coverage is the share of findings the model actually judged.
func (metrics Metrics) Coverage() float64 {
	return ratio(metrics.Judged, metrics.Total)
}

// SuppressedRatio is the share of findings that would be hidden.
func (metrics Metrics) SuppressedRatio() float64 {
	return ratio(metrics.Suppressed, metrics.Total)
}

// Precision is the share of hidden findings that really were noise.
func (metrics Metrics) Precision() float64 {
	return ratio(metrics.CorrectlySuppressed, metrics.Suppressed)
}

// Recall is the share of the known noise that would be hidden.
func (metrics Metrics) Recall() float64 {
	return ratio(metrics.CorrectlySuppressed, metrics.FalsePositives)
}

// MissedExposureRate is the share of all findings that are real exposures
// this threshold would hide.
//
// The number that decides whether denoising is safe to act on. Denoising that
// hides a real exposure is worse than no denoising, so it belongs beside any
// claim about how much noise was removed.
func (metrics Metrics) MissedExposureRate() float64 {
	return ratio(metrics.WronglySuppressed, metrics.Total)
}

// Summary renders the measurement for a report.
func (metrics Metrics) Summary() map[string]any {
	return map[string]any{
		"total":                metrics.Total,
		"judged":               metrics.Judged,
		"coverage":             round4(metrics.Coverage()),
		"threshold":            metrics.Threshold,
		"suppressed":           metrics.Suppressed,
		"suppressed_ratio":     round4(metrics.SuppressedRatio()),
		"precision":            round4(metrics.Precision()),
		"recall":               round4(metrics.Recall()),
		"wrongly_suppressed":   metrics.WronglySuppressed,
		"missed_exposure_rate": round4(metrics.MissedExposureRate()),
	}
}

// Measure compares verdicts against findings whose truth is known.
//
// A finding with no verdict is never counted as suppressed: silence from the
// model is not a judgement, and treating it as one would flatter the rate.
func Measure(labelled []LabelledFinding, results []Result, threshold float64) Metrics {
	if threshold <= 0 {
		threshold = DefaultThreshold
	}

	byKey := make(map[string]Result, len(results))
	for _, result := range results {
		if result.DedupKey != "" {
			byKey[result.DedupKey] = result
		}
	}

	metrics := Metrics{Total: len(labelled), Threshold: threshold}
	for _, finding := range labelled {
		if finding.IsFalsePositive() {
			metrics.FalsePositives++
		}

		result, judged := byKey[finding.DedupKey]
		if !judged || result.FalsePositiveConfidence == nil {
			continue
		}

		metrics.Judged++
		if *result.FalsePositiveConfidence < threshold {
			continue
		}

		metrics.Suppressed++
		if finding.IsFalsePositive() {
			metrics.CorrectlySuppressed++

			continue
		}
		metrics.WronglySuppressed++
	}

	return metrics
}

func ratio(part, whole int) float64 {
	if whole <= 0 {
		return 0
	}

	return float64(part) / float64(whole)
}

func round4(value float64) float64 {
	return math.Round(value*10000) / 10000
}
