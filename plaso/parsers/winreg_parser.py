"""Parser for Windows NT Registry (REGF) files."""

import io
import os
import time

from dfwinreg import errors as dfwinreg_errors
from dfwinreg import regf as dfwinreg_regf
from dfwinreg import registry as dfwinreg_registry
from dfwinreg import registry_searcher as dfwinreg_registry_searcher

from plaso.containers import events
from plaso.engine import artifact_filters
from plaso.lib import rust_accel
from plaso.lib import specification
from plaso.filters import path_filter
from plaso.parsers import interface
from plaso.parsers import logger
from plaso.parsers import manager


class WinRegistryParser(interface.FileObjectParser):
    """Parses Windows NT Registry (REGF) files."""

    NAME = "winreg"
    DATA_FORMAT = "Windows NT Registry (REGF) file"

    _plugin_classes = {}

    _ARTIFACTS_FILTER_HELPER = artifact_filters.ArtifactDefinitionsFiltersHelper

    _AMCACHE_ROOT_KEY_NAMES = frozenset(
        [
            "{11517b7c-e79d-4e20-961b-75a811715add}",
            "{356c48f6-2fee-e7ef-2a64-39f59ec3be22}",
        ]
    )

    _CONTROL_SET_PREFIX = ("HKEY_LOCAL_MACHINE\\System\\ControlSet").lower()

    _NORMALIZED_CONTROL_SET_PREFIX = (
        "HKEY_LOCAL_MACHINE\\System\\CurrentControlSet"
    ).lower()

    def __init__(self):
        """Initializes a parser."""
        super().__init__()
        self._path_filter = None
        self._plugins_per_key_path = {}
        self._plugins_without_key_paths = []

    def _CanProcessKeyWithPlugin(self, registry_key, plugin):
        """Determines if a plugin can process a Windows Registry key or its values.

        Args:
          registry_key (dfwinreg.WinRegistryKey): Windows Registry key.
          plugin (WindowsRegistryPlugin): Windows Registry plugin.

        Returns:
          bool: True if the Registry key can be processed with the plugin.
        """
        for registry_key_filter in plugin.FILTERS:
            # Skip filters that define key paths since they are already
            # checked by the path filter.
            if getattr(registry_key_filter, "key_paths", []):
                continue

            if registry_key_filter.Match(registry_key):
                return True

        return False

    def EnablePlugins(self, plugin_includes):
        """Enables parser plugins.

        Args:
          plugin_includes (set[str]): names of the plugins to enable, where
              set(['*']) represents all plugins. Note the default plugin, if
              it exists, is always enabled and cannot be disabled.
        """
        self._plugins_per_name = {}
        self._plugins_per_key_path = {}
        self._plugins_without_key_paths = []

        if not self._plugin_classes:
            return

        key_paths = []

        for plugin_name, plugin_class in self._plugin_classes.items():
            if plugin_name == self._default_plugin_name:
                self._default_plugin = plugin_class()
                continue

            if (
                plugin_includes != self.ALL_PLUGINS
                and plugin_name not in plugin_includes
            ):
                continue

            plugin_object = plugin_class()
            self._plugins_per_name[plugin_name] = plugin_object

            for registry_key_filter in plugin_object.FILTERS:
                plugin_key_paths = getattr(registry_key_filter, "key_paths", [])
                if (
                    not plugin_key_paths
                    and plugin_object not in self._plugins_without_key_paths
                ):
                    self._plugins_without_key_paths.append(plugin_object)
                    continue

                for plugin_key_path in plugin_key_paths:
                    lookup_path = plugin_key_path.lower()

                    existing_plugin = self._plugins_per_key_path.get(lookup_path)
                    if existing_plugin:
                        logger.warning(
                            f"Windows Registry key path: {plugin_key_path:s} defined "
                            f"by plugin: {plugin_object.NAME:s} already set by plugin: "
                            f"{existing_plugin.NAME:s}"
                        )
                        continue

                    self._plugins_per_key_path[lookup_path] = plugin_object

                    key_paths.append(lookup_path)

        self._path_filter = path_filter.PathFilterScanTree(
            key_paths, case_sensitive=False, path_segment_separator="\\"
        )

    @classmethod
    def GetFormatSpecification(cls):
        """Retrieves the format specification."""
        format_specification = specification.FormatSpecification(cls.NAME)
        format_specification.AddNewSignature(b"regf", offset=0)
        return format_specification

    def _ParseKeyWithPlugin(self, parser_mediator, win_registry, registry_key, plugin):
        """Parses the Registry key with a specific plugin.

        Args:
          parser_mediator (ParserMediator): parser mediator.
          win_registry (dfwinreg.WinRegistry): Windows Registry.
          registry_key (dfwinreg.WinRegistryKey): Windows Registry key.
          plugin (WindowsRegistryPlugin): Windows Registry plugin.
        """
        kwargs = {}
        for attribute_name, context_key_path in plugin.CONTEXT_KEYS.items():
            kwargs[attribute_name] = win_registry.GetKeyByPath(context_key_path)

        try:
            plugin.UpdateChainAndProcess(parser_mediator, registry_key, **kwargs)
        except (OSError, dfwinreg_errors.WinRegistryValueError) as exception:
            parser_mediator.ProduceWarning(
                f"in key: {registry_key.path:s} error: {exception!s}"
            )

    def _NormalizeKeyPath(self, key_path):
        """Normalizes a Windows Registry key path.

        Args:
          key_path (str): Windows Registry key path.

        Returns:
          str: normalized Windows Registry key path.
        """
        normalized_key_path = key_path.lower()
        # The Registry key path should start with:
        # HKEY_LOCAL_MACHINE\System\ControlSet followed by 3 digits
        # which makes 39 characters.
        if len(normalized_key_path) < 39 or not normalized_key_path.startswith(
            self._CONTROL_SET_PREFIX
        ):
            return normalized_key_path

        # Key paths that contain ControlSet### must be normalized to
        # CurrentControlSet.
        return "".join([self._NORMALIZED_CONTROL_SET_PREFIX, normalized_key_path[39:]])

    def _ParseKey(self, parser_mediator, win_registry, registry_key):
        """Parses the Registry key with a specific plugin.

        Args:
          parser_mediator (ParserMediator): parser mediator.
          win_registry (dfwinreg.WinRegistry): Windows Registry.
          registry_key (dfwinreg.WinRegistryKey): Windows Registry key.
        """
        matching_plugin = None

        logger.debug("Parsing Windows Registry key: %s", registry_key.path)

        normalized_key_path = self._NormalizeKeyPath(registry_key.path)
        if self._path_filter and self._path_filter.CheckPath(normalized_key_path):
            matching_plugin = self._plugins_per_key_path[normalized_key_path]
        else:
            for plugin in self._plugins_without_key_paths:
                profiling_name = "/".join([self.NAME, plugin.NAME])

                parser_mediator.SampleFormatCheckStartTiming(profiling_name)

                try:
                    if self._CanProcessKeyWithPlugin(registry_key, plugin):
                        matching_plugin = plugin
                        break

                finally:
                    parser_mediator.SampleFormatCheckStopTiming(profiling_name)

        if not matching_plugin:
            matching_plugin = self._default_plugin

        if matching_plugin:
            self._ParseKeyWithPlugin(
                parser_mediator, win_registry, registry_key, matching_plugin
            )

    def _ParseRecurseKeys(self, parser_mediator, win_registry, registry_key):
        """Parses the Registry keys recursively.

        Args:
          parser_mediator (ParserMediator): parser mediator.
          win_registry (dfwinreg.WinRegistry): Windows Registry.
          registry_key (dfwinreg.WinRegistryKey): Windows Registry key.
        """
        # Note that we do not use dfWinReg generators here to be able to catch
        # exceptions raised by corrupt files.

        self._ParseKey(parser_mediator, win_registry, registry_key)

        for subkey_index in range(registry_key.number_of_subkeys):
            if parser_mediator.abort:
                break

            try:
                subkey = registry_key.GetSubkeyByIndex(subkey_index)
                self._ParseRecurseKeys(parser_mediator, win_registry, subkey)

            except OSError as exception:
                parser_mediator.ProduceWarning(
                    f"in key: {registry_key.path:s} error: {exception!s}"
                )

    def _ParseKeysFromFindSpecs(self, parser_mediator, win_registry, find_specs):
        """Parses the Registry keys from FindSpecs.

        Args:
          parser_mediator (ParserMediator): parser mediator.
          win_registry (dfwinreg.WinRegistry): Windows Registry.
          find_specs (dfwinreg.FindSpecs): Keys to search for.
        """
        searcher = dfwinreg_registry_searcher.WinRegistrySearcher(win_registry)
        for registry_key_path in searcher.Find(find_specs=find_specs):
            if parser_mediator.abort:
                break

            registry_key = searcher.GetKeyByPath(registry_key_path)
            self._ParseKey(parser_mediator, win_registry, registry_key)

    _FAST_REGF_MAX_BYTES = 256 * 1024 * 1024

    def _CollectValueFilterSets(self):
        """Extracts value-name filter sets from non-path plugins.

        Returns:
          list[list[str]]: required value-name lists, or None if an unsupported
              custom filter is present (forcing full Python traversal).
        """
        from plaso.parsers.winreg_plugins import (  # pylint: disable=import-outside-toplevel
            interface as winreg_plugin_interface,
        )

        value_filter_sets = []
        for plugin in self._plugins_without_key_paths:
            for reg_filter in plugin.FILTERS:
                if getattr(reg_filter, "key_paths", []):
                    continue
                if isinstance(
                    reg_filter,
                    winreg_plugin_interface.WindowsRegistryKeyWithValuesFilter,
                ):
                    value_filter_sets.append(list(reg_filter._value_names))
                else:
                    return None
        return value_filter_sets

    def _TryParseFastRust(
        self,
        parser_mediator,
        win_registry,
        registry_file,
        root_key,
        key_path_prefix,
        hive_bytes,
    ):
        """Attempts to walk the REGF hive in Rust for winreg_default keys.

        Specialized plugin keys, edge cases, and corrupt subtrees are returned
        and processed through Plaso's unmodified Python WinReg plugins.

        Returns:
          bool: True if the fast path handled the hive, False to fall back.
        """
        rust_mod = rust_accel.GetRustModule()
        if rust_mod is None or hive_bytes is None:
            return False

        if parser_mediator.extract_winreg_binary_values:
            return False

        if (
            self._default_plugin is None
            or self._default_plugin.NAME != "winreg_default"
        ):
            return False

        # Respect per-key profiling if enabled.
        if (
            getattr(parser_mediator, "_format_checks_cpu_time_profiler", None)
            is not None
            or getattr(parser_mediator, "_parsers_memory_profiler", None) is not None
        ):
            return False

        storage_writer = getattr(parser_mediator, "_storage_writer", None)
        store = getattr(storage_writer, "_store", None)
        rust_store = getattr(store, "_rust_store", None)
        if rust_store is None:
            return False

        value_filter_sets = self._CollectValueFilterSets()
        if value_filter_sets is None:
            return False

        # Ensure stream hash attributes are precomputed identically to ProduceEventData.
        stream = getattr(parser_mediator, "_event_data_stream", None)
        stream_hash_attrs = getattr(
            parser_mediator, "_event_data_stream_hash_attributes", None
        )
        if stream is not None and stream_hash_attrs is None:
            stream_hash_attrs = events.CalculateEventDataStreamHashAttributes(stream)
            parser_mediator._event_data_stream_hash_attributes = stream_hash_attrs

        stream_ident = getattr(parser_mediator, "_event_data_stream_identifier", None)
        stream_id_str = stream_ident.CopyToString() if stream_ident else ""

        base_chain = parser_mediator.GetParserChain()
        parser_chain = (
            f"{base_chain:s}/winreg_default" if base_chain else "winreg_default"
        )

        store._CommitWriteCache(events.EventData.CONTAINER_TYPE)

        result = rust_mod.parse_regf_fast(
            hive_bytes,
            key_path_prefix or "",
            parser_chain,
            set(self._plugins_per_key_path.keys()),
            value_filter_sets,
            stream_id_str,
            list(stream_hash_attrs or ()),
            rust_store,
        )

        if result.produced_count:
            store._attribute_container_sequence_numbers[
                events.EventData.CONTAINER_TYPE
            ] += result.produced_count
            parser_mediator._number_of_event_data += result.produced_count
            parser_mediator.last_activity_timestamp = time.time()

        # Process specialized plugin keys and edge-case keys via unmodified Python plugins.
        for rel_path in result.fallback_rel_paths:
            if parser_mediator.abort:
                break
            key = root_key if not rel_path else registry_file.GetKeyByPath(rel_path)
            if key is not None:
                self._ParseKey(parser_mediator, win_registry, key)

        # Process any corrupt or non-ASCII subtrees cleanly via Python recursion.
        for rel_path in result.fallback_subtree_rel_paths:
            if parser_mediator.abort:
                break
            key = root_key if not rel_path else registry_file.GetKeyByPath(rel_path)
            if key is not None:
                self._ParseRecurseKeys(parser_mediator, win_registry, key)

        return True

    def ParseFileObject(self, parser_mediator, file_object):
        """Parses a Windows Registry file-like object.

        Args:
          parser_mediator (ParserMediator): parser mediator.
          file_object (dfvfs.FileIO): a file-like object.
        """
        code_page = parser_mediator.GetCodePage()

        hive_bytes = None
        open_file_object = file_object
        if (
            rust_accel.IsEnabled()
            and not parser_mediator.registry_find_specs
            and not parser_mediator.extract_winreg_binary_values
            and hasattr(file_object, "get_size")
            and file_object.get_size() <= self._FAST_REGF_MAX_BYTES
        ):
            try:
                file_object.seek(0, os.SEEK_SET)
                hive_bytes = file_object.read()
                open_file_object = io.BytesIO(hive_bytes)
            except OSError:
                hive_bytes = None
                open_file_object = file_object

        registry_file = dfwinreg_regf.REGFWinRegistryFile(ascii_codepage=code_page)

        try:
            registry_file.Open(open_file_object)
        except OSError as exception:
            parser_mediator.ProduceWarning(
                f"unable to open Windows Registry file with error: {exception!s}"
            )
            return

        try:
            win_registry = dfwinreg_registry.WinRegistry()

            key_path_prefix = win_registry.GetRegistryFileMapping(registry_file)
            registry_file.SetKeyPathPrefix(key_path_prefix)
            root_key = registry_file.GetRootKey()
            if root_key:
                # For now treat AMCache.hve separately.
                if root_key.name.lower() in self._AMCACHE_ROOT_KEY_NAMES:
                    self._ParseRecurseKeys(parser_mediator, win_registry, root_key)

                elif not parser_mediator.registry_find_specs:
                    if not self._TryParseFastRust(
                        parser_mediator,
                        win_registry,
                        registry_file,
                        root_key,
                        key_path_prefix,
                        hive_bytes,
                    ):
                        self._ParseRecurseKeys(parser_mediator, win_registry, root_key)

                elif not self._ARTIFACTS_FILTER_HELPER.CheckKeyCompatibility(
                    key_path_prefix
                ):
                    logger.warning(
                        f"Artifacts filters are not supported for Windows Registry "
                        f'file with key path prefix: "{key_path_prefix:s}".'
                    )
                else:
                    win_registry.MapFile(key_path_prefix, registry_file)
                    # Note that win_registry will close the mapped registry_file.
                    registry_file = None

                    self._ParseKeysFromFindSpecs(
                        parser_mediator,
                        win_registry,
                        parser_mediator.registry_find_specs,
                    )

        except OSError as exception:
            parser_mediator.ProduceWarning(f"{exception!s}")

        finally:
            if registry_file:
                registry_file.Close()


manager.ParsersManager.RegisterParser(WinRegistryParser)
