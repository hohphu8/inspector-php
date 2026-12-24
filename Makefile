PHP ?= php8.4
PHPIZE ?= phpize8.4
PHP_CONFIG ?= php-config8.4
BUILD_DIR ?= build
ASAN_BUILD_DIR ?= build-asan

.PHONY: all core ext ext-configure test test-core test-core-asan test-ext test-fpm test-laravel test-laravel-http test-mysqli bench bench-fpm bench-laravel bench-memory clean

all: core ext

core:
	cmake -S . -B $(BUILD_DIR) -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo
	cmake --build $(BUILD_DIR)

ext/Makefile: ext/config.m4
	$(MAKE) core
	cd ext && $(PHPIZE)
	cd ext && ./configure --enable-inspector --with-php-config=$(PHP_CONFIG) --with-inspector-core-dir=$(CURDIR)/$(BUILD_DIR)/core

ext-configure: core
	cd ext && $(PHPIZE)
	cd ext && ./configure --enable-inspector --with-php-config=$(PHP_CONFIG) --with-inspector-core-dir=$(CURDIR)/$(BUILD_DIR)/core

ext: core ext/Makefile
	if [ $(BUILD_DIR)/core/libinspector_core.a -nt ext/modules/inspector.so ]; then rm -f ext/inspector.la ext/modules/inspector.so; fi
	$(MAKE) -C ext

test-core: core
	ctest --test-dir $(BUILD_DIR) --output-on-failure

test-core-asan:
	cmake -S . -B $(ASAN_BUILD_DIR) -G Ninja -DCMAKE_BUILD_TYPE=Debug -DINSPECTOR_ENABLE_SANITIZERS=ON
	cmake --build $(ASAN_BUILD_DIR)
	ctest --test-dir $(ASAN_BUILD_DIR) --output-on-failure

test-ext: ext
	$(MAKE) -C ext test NO_INTERACTION=1 TESTS=tests/

test-fpm: all
	$(PHP) benchmarks/fpm_run.php verify

test-laravel: all
	$(PHP) benchmarks/laravel_run.php verify

test-laravel-http: all
	$(PHP) benchmarks/laravel_run.php verify-http

test-mysqli: all
	$(PHP) benchmarks/mysqli_run.php

test: test-core test-core-asan test-ext

bench: all
	./$(BUILD_DIR)/benchmarks/inspector_core_bench
	$(PHP) benchmarks/run.php

bench-fpm: all
	$(PHP) benchmarks/fpm_run.php all

bench-laravel: all
	$(PHP) benchmarks/laravel_run.php bench

bench-memory: all
	$(PHP) benchmarks/laravel_run.php bench-memory

clean:
	rm -rf $(BUILD_DIR) $(ASAN_BUILD_DIR)
	if [ -f ext/Makefile ]; then $(MAKE) -C ext clean; fi
	if [ -f ext/configure ]; then cd ext && $(PHPIZE) --clean; fi
