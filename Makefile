PY := .venv/bin/python

.PHONY: setup download store smoke groundtruth crawl analyze validate tls plots enrich compare dashboard clean-processed

setup:            ## venvs, Chrome for Testing, certs, tracker lists
	./setup.sh

download:         ## fetch CWS extensions listed in extensions/extensions.csv (+ store listing details)
	$(PY) -m extensions.download
	$(PY) -m extensions.store

store:            ## CWS listing details: users, rating, developer, privacy disclosure -> extensions/store_metadata.csv
	$(PY) -m extensions.store

smoke:            ## ~2 min end-to-end check with one ground-truth extension
	$(PY) -m crawler.run_crawl --ids akeooebihjdmhiihihbpobanpkaiinhi --modes mitm --reps-mitm 1 --quick --headless --no-baseline

groundtruth:      ## all ground-truth extensions + baselines, both modes (short durations)
	$(PY) -m crawler.run_crawl --category groundtruth --reps-mitm 1 --reps-native 1 --quick --headless

crawl:            ## full crawl (resumable) using settings.yaml
	$(PY) -m crawler.run_crawl --headless

analyze:          ## parse -> label -> leaks -> metrics
	$(PY) -m analysis.normalize
	$(PY) -m analysis.attribute
	$(PY) -m analysis.leaks
	$(PY) -m analysis.metrics

validate:         ## attribution accuracy on ground-truth runs (after analyze)
	$(PY) -m analysis.validate_groundtruth

tls:              ## active sslyze scan + TLS/CA grading of extension-contacted hosts (after analyze)
	$(PY) -m analysis.tls_scan
	$(PY) -m analysis.tls_security

plots:            ## report figures -> report/figures/ (after analyze; TLS grades need tls)
	$(PY) -m analysis.plots

enrich:           ## add first-party, store-disclosure, idle-tracker, proxy columns to existing metrics CSVs (no raw data needed)
	$(PY) -m analysis.enrich_metrics

compare:          ## historical comparison with Starov 2017 / Ex-Ray 2017 / Arcanum 2024 (after analyze)
	$(PY) -m analysis.prior_work

dashboard:        ## live dashboard at http://127.0.0.1:8000 (paste a CWS link to measure it)
	$(PY) -m dashboard

clean-processed:  ## drop derived tables (raw data is kept)
	rm -rf data/processed
