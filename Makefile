PYTHON ?= python3
PREFIX ?= /usr/local

.PHONY: test install proto release clean

test:
	$(PYTHON) -m unittest -v tests.test_outwatch

install:
	$(PYTHON) -m pip install --break-system-packages . || $(PYTHON) -m pip install .

release:
	$(PYTHON) scripts/build_release.py

proto:
	$(PYTHON) -m grpc_tools.protoc -I proto --python_out=outwatch/proto --grpc_python_out=outwatch/proto proto/ui.proto
	sed -i 's/^import ui_pb2 as ui__pb2$$/from . import ui_pb2 as ui__pb2/' outwatch/proto/ui_pb2_grpc.py

clean:
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +
	find . -name '*.pyc' -delete
