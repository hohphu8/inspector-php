PHP_ARG_ENABLE([inspector],
  [whether to enable inspector support],
  [AS_HELP_STRING([--enable-inspector],
    [Enable inspector support])],
  [no])

PHP_ARG_WITH([inspector-core-dir],
  [path to built libinspector_core.a directory],
  [AS_HELP_STRING([--with-inspector-core-dir=DIR],
    [Directory containing libinspector_core.a])],
  [no],
  [no])

if test "$PHP_INSPECTOR" != "no"; then
  PHP_REQUIRE_CXX()

  if test "$PHP_INSPECTOR_CORE_DIR" != "no" && test -n "$PHP_INSPECTOR_CORE_DIR"; then
    INSPECTOR_CORE_LIBDIR="$PHP_INSPECTOR_CORE_DIR"
  else
    INSPECTOR_CORE_LIBDIR="$abs_srcdir/../build/core"
  fi

  if test ! -f "$INSPECTOR_CORE_LIBDIR/libinspector_core.a"; then
    AC_MSG_ERROR([libinspector_core.a not found in $INSPECTOR_CORE_LIBDIR. Build core first via CMake (cmake -S . -B build && cmake --build build).])
  fi

  PHP_ADD_INCLUDE([$abs_srcdir/../core/include])
  PHP_ADD_LIBRARY_WITH_PATH([inspector_core], [$INSPECTOR_CORE_LIBDIR], [INSPECTOR_SHARED_LIBADD])
  PHP_ADD_LIBRARY([stdc++], [1], [INSPECTOR_SHARED_LIBADD])
  PHP_SUBST([INSPECTOR_SHARED_LIBADD])

  INSPECTOR_CFLAGS="-Wall -Wextra -Wno-unused-parameter"
  INSPECTOR_CXXFLAGS="-std=c++20 -Wall -Wextra -Wpedantic"

  PHP_NEW_EXTENSION([inspector], [inspector.c], [$ext_shared],, [$INSPECTOR_CFLAGS], [cxx])

  if test "$ext_shared" = "yes"; then
    PHP_ADD_SOURCES_X([$ext_dir], [inspector_bridge.cpp], [$INSPECTOR_CXXFLAGS -DZEND_COMPILE_DL_EXT=1], [shared_objects_inspector], [yes])
  else
    PHP_ADD_SOURCES([$ext_dir], [inspector_bridge.cpp], [$INSPECTOR_CXXFLAGS])
  fi
fi
