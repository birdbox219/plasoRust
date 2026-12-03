"""SQLite-based storage file."""

import ast
import json
import os
import sqlite3
import zlib

from acstore import sqlite_store
from acstore.containers import interface as containers_interface

from dfdatetime import interface as dfdatetime_interface

from plaso.containers import events
from plaso.lib import definitions
from plaso.lib import rust_accel
from plaso.serializer import json_serializer


class _RustCursorAdapter:
    """Thin DB-API 2.0 cursor adapter backed by ``plaso._rust.RustSQLiteStore``."""

    def __init__(self, rust_store):
        self._store = rust_store
        self._rows = []
        self._index = 0

    def execute(self, query, parameters=None):
        """Executes a SQL query against the underlying RustSQLiteStore."""
        self._rows = self._store.execute_query(query, parameters)
        self._index = 0
        return self

    def fetchone(self):
        """Returns the next row from the most recent query or None."""
        if self._index < len(self._rows):
            row = self._rows[self._index]
            self._index += 1
            return row
        return None

    def fetchall(self):
        """Returns all remaining rows from the most recent query."""
        if self._index == 0:
            rows = self._rows
        else:
            rows = self._rows[self._index :]
        self._index = len(self._rows)
        return rows


class _RustConnectionAdapter:
    """Thin DB-API 2.0 connection adapter backed by ``plaso._rust.RustSQLiteStore``."""

    def __init__(self, rust_store):
        self._store = rust_store

    def cursor(self):
        """Creates a new cursor adapter sharing the RustSQLiteStore connection."""
        return _RustCursorAdapter(self._store)

    def commit(self):
        """Flushes and commits buffered writes."""
        self._store.commit()

    def close(self):
        """Flushes and closes the underlying SQLite connection."""
        self._store.close()


class SQLiteStorageFile(sqlite_store.SQLiteAttributeContainerStore):
    """SQLite-based storage file.

    Attributes:
      compression_format (str): compression format.
    """

    _FORMAT_VERSION = 20260516

    # The earliest format version, stored in-file, that this class
    # is able to append (write).
    _APPEND_COMPATIBLE_FORMAT_VERSION = 20260516

    # The earliest format version, stored in-file, that this class
    # is able to upgrade (write new format features).
    _UPGRADE_COMPATIBLE_FORMAT_VERSION = 20260516

    # The earliest format version, stored in-file, that this class
    # is able to read.
    _READ_COMPATIBLE_FORMAT_VERSION = 20260516

    _CONTAINER_TYPE_EVENT = events.EventObject.CONTAINER_TYPE
    _CONTAINER_TYPE_EVENT_DATA = events.EventData.CONTAINER_TYPE
    _CONTAINER_TYPE_EVENT_TAG = events.EventTag.CONTAINER_TYPE

    def __init__(self):
        """Initializes a SQLite-based storage file."""
        super().__init__()
        self._rust_store = None
        self._serializer = json_serializer.JSONAttributeContainerSerializer
        self._serializers_profiler = None

        self.compression_format = definitions.COMPRESSION_FORMAT_ZLIB

    def _CheckStorageMetadata(self, metadata_values, check_readable_only=False):
        """Checks the storage metadata.

        Args:
          metadata_values (dict[str, str]): metadata values per key.
          check_readable_only (Optional[bool]): whether the store should only be checked
              to see if it can be read. If False, the store will be checked to see if it
              can be read and written to.

        Raises:
          OSError: if the format version or the serializer format is not supported.
        """
        super()._CheckStorageMetadata(
            metadata_values, check_readable_only=check_readable_only
        )
        compression_format = metadata_values.get("compression_format")
        if compression_format not in definitions.COMPRESSION_FORMATS:
            raise OSError(f"Unsupported compression format: {compression_format!s}")

    def _CreateAttributeContainerFromRow(
        self, container_type, column_names, row, first_column_index
    ):
        """Creates an attribute container of a row in the database.

        Args:
          container_type (str): attribute container type.
          column_names (list[str]): names of the columns selected.
          row (sqlite.Row): row as a result from a SELECT query.
          first_column_index (int): index of the first column in row.

        Returns:
          AttributeContainer: attribute container.
        """
        schema = self._GetAttributeContainerSchema(container_type)
        if schema and container_type != self._CONTAINER_TYPE_EVENT_DATA:
            return super()._CreateAttributeContainerFromRow(
                container_type, column_names, row, first_column_index
            )

        rust_mod = rust_accel.GetRustModule()
        if (
            rust_mod is not None
            and container_type == self._CONTAINER_TYPE_EVENT_DATA
            and not self._storage_profiler
            and not self._serializers_profiler
        ):
            raw_cell = row[first_column_index]
            if not raw_cell:
                return None
            if isinstance(raw_cell, str):
                raw_cell = raw_cell.encode("utf-8")
            is_zlib = self.compression_format == definitions.COMPRESSION_FORMAT_ZLIB
            return rust_mod.deserialize_event_data(
                raw_cell,
                is_zlib,
                self._serializer._CONTAINERS_MANAGER.CreateAttributeContainer,
                self._serializer._ConvertJSONToValue,
                containers_interface.AttributeContainerIdentifier,
            )

        if self.compression_format == definitions.COMPRESSION_FORMAT_ZLIB:
            compressed_data = row[first_column_index]
            serialized_data = zlib.decompress(compressed_data)
        else:
            compressed_data = b""
            serialized_data = row[first_column_index]
            if isinstance(serialized_data, str):
                serialized_data = serialized_data.encode("utf-8")

        if self._storage_profiler:
            self._storage_profiler.Sample(
                "read_create",
                "read",
                container_type,
                len(serialized_data),
                len(compressed_data),
            )

        return self._DeserializeAttributeContainer(container_type, serialized_data)

    def _CreateAttributeContainerTable(self, container_type):
        """Creates a table for a specific attribute container type.

        Args:
          container_type (str): attribute container type.

        Raises:
          OSError: when there is an error querying the storage file or if an unsupported
              attribute container is provided.
        """
        schema = self._GetAttributeContainerSchema(container_type)
        if schema and container_type != self._CONTAINER_TYPE_EVENT_DATA:
            super()._CreateAttributeContainerTable(container_type)
        else:
            if self.compression_format == definitions.COMPRESSION_FORMAT_ZLIB:
                data_column_type = "BLOB"
            else:
                data_column_type = "TEXT"

            query = (
                f"CREATE TABLE {container_type:s} (_identifier INTEGER PRIMARY KEY "
                f"AUTOINCREMENT, _data {data_column_type:s});"
            )
            try:
                self._cursor.execute(query)
            except (sqlite3.InterfaceError, sqlite3.OperationalError) as exception:
                raise OSError(f"Unable to query storage file with error: {exception!s}")

        if container_type == self._CONTAINER_TYPE_EVENT_TAG:
            query = "CREATE INDEX event_tag_per_event ON event_tag (_event_identifier)"
            try:
                self._cursor.execute(query)
            except (sqlite3.InterfaceError, sqlite3.OperationalError) as exception:
                raise OSError(f"Unable to query storage file with error: {exception!s}")

    def _DeserializeAttributeContainer(self, container_type, serialized_data):
        """Deserializes an attribute container.

        Args:
          container_type (str): attribute container type.
          serialized_data (bytes): serialized attribute container data.

        Returns:
          AttributeContainer: attribute container or None.

        Raises:
          OSError: if the serialized data cannot be decoded.
        """
        if not serialized_data:
            return None

        if self._serializers_profiler:
            self._serializers_profiler.StartTiming(container_type)

        try:
            serialized_string = serialized_data.decode("utf-8")
            container = self._serializer.ReadSerialized(serialized_string)

        except UnicodeDecodeError as exception:
            raise OSError(f"Unable to decode serialized data with error: {exception!s}")

        except (TypeError, ValueError) as exception:
            # TODO: consider re-reading attribute container with error correction.
            raise OSError(f"Unable to read serialized data with error: {exception!s}")

        finally:
            if self._serializers_profiler:
                self._serializers_profiler.StopTiming(container_type)

        if container.CONTAINER_TYPE == self._CONTAINER_TYPE_EVENT_DATA:
            serialized_identifier = getattr(
                container, "_event_data_stream_identifier", None
            )
            if serialized_identifier:
                event_data_stream_identifier = (
                    containers_interface.AttributeContainerIdentifier()
                )
                event_data_stream_identifier.CopyFromString(serialized_identifier)
                container.SetEventDataStreamIdentifier(event_data_stream_identifier)

        return container

    def _ReadAndCheckStorageMetadata(self, check_readable_only=False):
        """Reads storage metadata and checks that the values are valid.

        Args:
          check_readable_only (Optional[bool]): whether the store should only be checked
              to see if it can be read. If False, the store will be checked to see if it
              can be read and written to.

        Raises:
          OSError: when there is an error querying the attribute container store.
        """
        metadata_values = self._ReadMetadata()

        self._CheckStorageMetadata(
            metadata_values, check_readable_only=check_readable_only
        )
        self.format_version = metadata_values["format_version"]
        self.compression_format = metadata_values["compression_format"]
        self.serialization_format = metadata_values["serialization_format"]

    def _SerializeAttributeContainer(self, container):
        """Serializes an attribute container.

        Args:
          container (AttributeContainer): attribute container.

        Returns:
          bytes: serialized attribute container.

        Raises:
          OSError: if the attribute container cannot be serialized.
        """
        if self._serializers_profiler:
            self._serializers_profiler.StartTiming(container.CONTAINER_TYPE)

        try:
            json_dict = self._serializer.WriteSerializedDict(container)

            if container.CONTAINER_TYPE == self._CONTAINER_TYPE_EVENT_DATA:
                event_data_stream_identifier = container.GetEventDataStreamIdentifier()
                if event_data_stream_identifier:
                    json_dict["_event_data_stream_identifier"] = (
                        event_data_stream_identifier.CopyToString()
                    )

            try:
                serialized_string = json.dumps(json_dict)
            except TypeError as exception:
                raise OSError(
                    f"Unable to serialize attribute container: "
                    f"{container.CONTAINER_TYPE:s} with error: {exception!s}."
                )

            if not serialized_string:
                raise OSError(
                    f"Unable to serialize attribute container: "
                    f"{container.CONTAINER_TYPE:s}"
                )

            serialized_string = serialized_string.encode("utf-8")

        finally:
            if self._serializers_profiler:
                self._serializers_profiler.StopTiming(container.CONTAINER_TYPE)

        return serialized_string

    def _WriteMetadata(self):
        """Writes metadata.

        Raises:
          OSError: when there is an error querying the attribute container store.
        """
        try:
            self._cursor.execute(self._CREATE_METADATA_TABLE_QUERY)
        except (sqlite3.InterfaceError, sqlite3.OperationalError) as exception:
            raise OSError(
                f"Unable to query attribute container store with error: "
                f"{exception!s}"
            )

        self._WriteMetadataValue("format_version", f"{self._FORMAT_VERSION:d}")
        self._WriteMetadataValue("compression_format", self.compression_format)
        self._WriteMetadataValue("serialization_format", self.serialization_format)

    def _WriteNewAttributeContainer(self, container):
        """Writes a new attribute container to the store.

        The table for the container type must exist.

        Args:
          container (AttributeContainer): attribute container.

        Raises:
          OSError: when there is an error querying the storage file.
        """
        schema = self._GetAttributeContainerSchema(container.CONTAINER_TYPE)
        if schema and container.CONTAINER_TYPE != self._CONTAINER_TYPE_EVENT_DATA:
            super()._WriteNewAttributeContainer(container)
        else:
            next_sequence_number = self._GetAttributeContainerNextSequenceNumber(
                container.CONTAINER_TYPE
            )
            if next_sequence_number == 1 and not self._HasTable(
                container.CONTAINER_TYPE
            ):
                self._CreateAttributeContainerTable(container.CONTAINER_TYPE)

            identifier = containers_interface.AttributeContainerIdentifier(
                name=container.CONTAINER_TYPE, sequence_number=next_sequence_number
            )
            container.SetIdentifier(identifier)

            rust_mod = rust_accel.GetRustModule()
            if (
                rust_mod is not None
                and self._rust_store is not None
                and container.CONTAINER_TYPE == self._CONTAINER_TYPE_EVENT_DATA
            ):
                try:
                    raw_len, stored_len = (
                        self._rust_store.serialize_and_enqueue_event_data(
                            container,
                            dfdatetime_interface.DateTimeValues,
                            containers_interface.AttributeContainerIdentifier,
                            self._serializer._ConvertValueToJSON,
                        )
                    )
                except ValueError:
                    is_zlib = (
                        self.compression_format == definitions.COMPRESSION_FORMAT_ZLIB
                    )
                    serialized_data = self._SerializeAttributeContainer(container)
                    raw_len = len(serialized_data)
                    if is_zlib:
                        blob = rust_mod.compress_zlib(serialized_data)
                        stored_len = len(blob)
                    else:
                        blob = serialized_data
                        stored_len = 0
                    self._rust_store.enqueue_event_data_blob(blob)

                if self._storage_profiler:
                    self._storage_profiler.Sample(
                        "write_new",
                        "write",
                        container.CONTAINER_TYPE,
                        raw_len,
                        stored_len,
                    )
                return

            serialized_data = self._SerializeAttributeContainer(container)

            if self.compression_format == definitions.COMPRESSION_FORMAT_ZLIB:
                compressed_data = zlib.compress(serialized_data)
                column_value = sqlite3.Binary(compressed_data)
            else:
                compressed_data = b""
                column_value = serialized_data

            if self._storage_profiler:
                self._storage_profiler.Sample(
                    "write_new",
                    "write",
                    container.CONTAINER_TYPE,
                    len(serialized_data),
                    len(compressed_data),
                )

            column_names = ["_data"]
            values = [column_value]

            self._CacheAttributeContainerForWrite(
                container.CONTAINER_TYPE, column_names, values
            )
            self._CacheAttributeContainerByIndex(container, next_sequence_number - 1)

    def Close(self):
        """Closes the storage file."""
        try:
            super().Close()
        finally:
            self._rust_store = None

    def Open(self, path=None, read_only=True, **unused_kwargs):
        """Opens the storage file, using RustSQLiteStore when enabled."""
        rust_mod = rust_accel.GetRustModule()
        if rust_mod is None:
            super().Open(path=path, read_only=read_only, **unused_kwargs)
            return

        if self._is_open:
            raise OSError("Attribute container store already opened.")

        if not path:
            raise ValueError("Missing path.")

        abs_path = os.path.abspath(path)
        is_zlib = self.compression_format == definitions.COMPRESSION_FORMAT_ZLIB
        rust_store = rust_mod.RustSQLiteStore(
            abs_path, read_only=read_only, compress_zlib=is_zlib
        )

        self._rust_store = rust_store
        self._connection = _RustConnectionAdapter(rust_store)
        self._cursor = self._connection.cursor()
        self._is_open = True
        self._read_only = read_only

        try:
            if read_only:
                self._ReadAndCheckStorageMetadata(check_readable_only=True)
            else:
                if not self._HasTable("metadata"):
                    self._WriteMetadata()
                else:
                    self._ReadAndCheckStorageMetadata()
                    self._UpdateStorageMetadataFormatVersion()

                self._connection.commit()

            rust_store.set_compression(
                self.compression_format == definitions.COMPRESSION_FORMAT_ZLIB, 3
            )

            for container_type in self._containers_manager.GetContainerTypes():
                next_sequence_number = self._GetNumberOfAttributeContainerRows(
                    container_type
                )
                self._SetAttributeContainerNextSequenceNumber(
                    container_type, next_sequence_number
                )
        except Exception:
            try:
                rust_store.close()
            except Exception:  # pylint: disable=broad-except
                pass
            self._rust_store = None
            self._connection = None
            self._cursor = None
            self._is_open = False
            raise

    def GetAttributeContainerByIndex(self, container_type, index):
        """Retrieves a specific attribute container.

        Args:
          container_type (str): attribute container type.
          index (int): attribute container index.

        Returns:
          AttributeContainer: attribute container or None if not available.

        Raises:
          OSError: when the store is closed or when there is an error querying the
              storage file.
        """
        schema = self._GetAttributeContainerSchema(container_type)
        if schema and container_type != self._CONTAINER_TYPE_EVENT_DATA:
            return super().GetAttributeContainerByIndex(container_type, index)

        container = self._GetCachedAttributeContainer(container_type, index)
        if container:
            return container

        self._CommitWriteCache(container_type)

        if not self._attribute_container_sequence_numbers[container_type]:
            return None

        column_names = ["_data"]

        row_number = index + 1
        column_names = ", ".join(column_names)
        query = (
            f"SELECT {column_names:s} FROM {container_type:s} "
            f"WHERE rowid = {row_number:d}"
        )
        try:
            self._cursor.execute(query)
        except (sqlite3.InterfaceError, sqlite3.OperationalError) as exception:
            raise OSError(f"Unable to query storage file with error: {exception!s}")

        if self._storage_profiler:
            self._storage_profiler.StartTiming("get_container_by_index")

        try:
            row = self._cursor.fetchone()

        finally:
            if self._storage_profiler:
                self._storage_profiler.StopTiming("get_container_by_index")

        if not row:
            return None

        container = self._CreateAttributeContainerFromRow(
            container_type, column_names, row, 0
        )
        identifier = containers_interface.AttributeContainerIdentifier(
            name=container_type, sequence_number=row_number
        )
        container.SetIdentifier(identifier)

        self._CacheAttributeContainerByIndex(container, index)
        return container

    def GetAttributeContainers(self, container_type, filter_expression=None):
        """Retrieves a specific type of stored attribute containers.

        Args:
          container_type (str): attribute container type.
          filter_expression (Optional[str]): expression to filter the resulting
              attribute containers by.

        Yields:
          AttributeContainer: attribute container.

        Raises:
          OSError: when there is an error querying the storage file.
        """
        schema = self._GetAttributeContainerSchema(container_type)
        if schema and container_type != self._CONTAINER_TYPE_EVENT_DATA:
            yield from super().GetAttributeContainers(
                container_type, filter_expression=filter_expression
            )
        else:
            sql_filter_expression = None
            if filter_expression:
                expression_ast = ast.parse(filter_expression, mode="eval")
                sql_filter_expression = sqlite_store.PythonAST2SQL(expression_ast.body)

            yield from self._GetAttributeContainersWithFilter(
                container_type,
                column_names=["_data"],
                filter_expression=sql_filter_expression,
            )

    def GetSortedEvents(self, time_range=None):
        """Retrieves the events in increasing chronological order.

        Args:
          time_range (Optional[TimeRange]): time range used to filter events that fall
              in a specific period.

        Returns:
          generator(EventObject): event generator.
        """
        schema = self._GetAttributeContainerSchema(self._CONTAINER_TYPE_EVENT)
        column_names = sorted(schema.keys())

        filter_expression = None
        if time_range:
            filter_expression = []

            if time_range.start_timestamp:
                filter_expression.append(f"timestamp >= {time_range.start_timestamp:d}")

            if time_range.end_timestamp:
                filter_expression.append(f"timestamp <= {time_range.end_timestamp:d}")

            filter_expression = " AND ".join(filter_expression)

        return self._GetAttributeContainersWithFilter(
            self._CONTAINER_TYPE_EVENT,
            column_names=column_names,
            filter_expression=filter_expression,
            order_by="timestamp",
        )

    def PrefetchAttributeContainers(self, container_type, indexes):
        """Reads specific attribute containers into the read cache.

        Only event data attribute containers are prefetched, other attribute
        container types are ignored.

        Args:
          container_type (str): attribute container type.
          indexes (list[int]): attribute container indexes.

        Raises:
          OSError: when there is an error querying the storage file.
        """
        if container_type != self._CONTAINER_TYPE_EVENT_DATA:
            return

        row_numbers = sorted(
            {
                index + 1
                for index in indexes
                if not self._GetCachedAttributeContainer(container_type, index)
            }
        )
        if not row_numbers:
            return

        self._CommitWriteCache(container_type)

        if not self._attribute_container_sequence_numbers[container_type]:
            return

        row_numbers_string = ", ".join(f"{row_number:d}" for row_number in row_numbers)
        query = (
            f"SELECT rowid, _data FROM {container_type:s} "
            f"WHERE rowid IN ({row_numbers_string:s})"
        )
        try:
            self._cursor.execute(query)
        except (sqlite3.InterfaceError, sqlite3.OperationalError) as exception:
            raise OSError(f"Unable to query storage file with error: {exception!s}")

        if self._storage_profiler:
            self._storage_profiler.StartTiming("prefetch_containers")

        try:
            rows = self._cursor.fetchall()

        finally:
            if self._storage_profiler:
                self._storage_profiler.StopTiming("prefetch_containers")

        for row in rows:
            container = self._CreateAttributeContainerFromRow(
                container_type, ["_data"], row, 1
            )
            identifier = containers_interface.AttributeContainerIdentifier(
                name=container_type, sequence_number=row[0]
            )
            container.SetIdentifier(identifier)

            self._CacheAttributeContainerByIndex(container, row[0] - 1)

    def SetSerializersProfiler(self, serializers_profiler):
        """Sets the serializers profiler.

        Args:
          serializers_profiler (SerializersProfiler): serializers profiler.
        """
        self._serializers_profiler = serializers_profiler
