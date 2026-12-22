.PHONY: run test check
run:
	python3 -B check_allowlist.py --demo
test:
	python3 -B -m unittest discover -s tests -v
check:
	python3 -IB -W error -m unittest discover -s tests
