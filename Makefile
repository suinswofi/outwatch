PYTHON ?= python3
PREFIX ?= /usr/local

.PHONY: test test-real test-live test-release-build install proto release clean daemon

test:
	$(PYTHON) -m unittest discover -v -s tests -p 'test_*.py'

test-real:
	$(PYTHON) scripts/build_opensnitchd.py
	$(PYTHON) -m unittest -v tests.test_real_daemon

test-live:
	OUTWATCH_LIVE_NETWORK_TESTS=1 $(PYTHON) -m unittest -v tests.test_curl_harness.CurlHarnessTests.test_live_curl_to_example_com_through_outwatch

test-release-build:
	OUTWATCH_TEST_RELEASE_BUILD=1 $(PYTHON) -m unittest -v tests.test_release_build

install:
	$(PYTHON) -m pip install --break-system-packages . || $(PYTHON) -m pip install .

release:
	$(PYTHON) scripts/build_release.py

daemon:
	$(PYTHON) scripts/build_opensnitchd.py

proto:
	$(PYTHON) -m grpc_tools.protoc -I proto --python_out=outwatch/proto --grpc_python_out=outwatch/proto proto/ui.proto
	sed -i 's/^import ui_pb2 as ui__pb2$$/from . import ui_pb2 as ui__pb2/' outwatch/proto/ui_pb2_grpc.py

clean:
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +
	find . -name '*.pyc' -delete
