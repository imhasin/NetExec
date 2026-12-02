from io import BytesIO
import os
import re
from nxc.config import process_secret
from nxc.connection import connection
from nxc.helpers.logger import highlight
from nxc.logger import NXCAdapter
from ftplib import FTP, error_perm, error_temp

# Hard ceiling on recursion depth, independent of --max-recurse-depth, so a hostile
# or misbehaving server can't force unbounded recursion even if a larger value is passed
MAX_RECURSE_DEPTH_CEILING = 500
# Hard cap on the number of entries a single recursive walk will process, to bound
# memory/time usage against a server that returns an extremely large or crafted listing
MAX_RECURSE_ENTRIES = 50000

# Unix `ls -l` style LIST output, e.g.:
#   drwxr-xr-x    2 user     group        4096 Jan 01 00:00 dirname
#   lrwxrwxrwx    1 user     group          10 Jan 01 00:00 link -> target
UNIX_LIST_RE = re.compile(r"^(?P<type>[-dlbcps])[-rwxXsStT]{9}\s+\d+\s+\S+\s+\S+\s+\d+\s+\w+\s+\d+\s+[\d:]+\s+(?P<name>.+)$")
# Windows/IIS style LIST output, e.g.:
#   12-02-26  08:40AM       <DIR>          dirname
#   12-02-26  08:40AM                 1234 filename
WINDOWS_LIST_RE = re.compile(r"^\d{2}-\d{2}-\d{2,4}\s+\d{2}:\d{2}(?:AM|PM)\s+(?P<size><DIR>|\d+)\s+(?P<name>.+)$")


def parse_list_line(line):
    """Parse a single LIST response line (Unix 'ls -l' or Windows/IIS format).

    Returns an (name, is_dir) tuple, or None if the line could not be parsed.
    """
    match = UNIX_LIST_RE.match(line)
    if match:
        name = match.group("name")
        entry_type = match.group("type")
        if entry_type == "l" and " -> " in name:
            # Symlinks are rendered as "name -> target"; we only want the link's own name.
            # LIST gives us no reliable way to tell whether the target is a directory, so
            # treat it as a directory candidate: walk_remote_tree will try to cwd into it,
            # which safely resolves the question (and a symlink to a file just fails to
            # enter and is skipped, same as any other entry we can't descend into)
            name = name.split(" -> ", 1)[0]
            return name, True
        return name, entry_type == "d"

    match = WINDOWS_LIST_RE.match(line)
    if match:
        return match.group("name"), match.group("size") == "<DIR>"

    return None


def is_safe_entry_name(name):
    """Reject a listing entry name that could escape the local destination directory.

    Remote directory/file names are attacker-controlled input from the FTP server, so
    every path component used to build a local filesystem path must be validated on
    its own (never joined as a raw multi-segment path) before it touches the filesystem.
    """
    if not name or name in (".", ".."):
        return False
    # No path separators of either flavor, and no embedded NUL/CR/LF (the latter two
    # would be rejected by ftplib before hitting the wire anyway, but we'd rather skip
    # the entry cleanly than let that surface as an unhandled exception)
    return not any(c in name for c in ("/", "\\", "\x00", "\r", "\n"))


class ftp(connection):
    def __init__(self, args, db, host):
        self.protocol = "FTP"
        self.welcome_banner = ""

        super().__init__(args, db, host)

    def proto_logger(self):
        self.logger = NXCAdapter(
            extra={
                "protocol": "FTP",
                "host": self.host,
                "port": self.port,
                "hostname": self.hostname,
            }
        )

    def enum_host_info(self):
        welcome = self.conn.getwelcome()
        self.logger.debug(f"Welcome result: {welcome}")
        self.welcome_banner = " - ".join(line.removeprefix("220").lstrip() for line in welcome.splitlines())
        self.logger.debug(f"Remote version: {self.welcome_banner}")

    def print_host_info(self):
        self.logger.display(f"Banner: {self.welcome_banner}")

    def create_conn_obj(self):
        self.conn = FTP()
        try:
            self.conn.connect(host=self.host, port=self.port)
        except Exception as e:
            self.logger.debug(f"Error connecting to FTP host: {e}")
            return False
        return True

    def plaintext_login(self, username, password):
        if not self.conn.sock:
            self.create_conn_obj()
        try:
            self.logger.debug(self.conn.sock)
            resp = self.conn.login(user=username, passwd=password)
            self.logger.debug(f"Response: {resp}")
        except Exception as e:
            self.logger.fail(f"{username}:{process_secret(password)} (Response:{e})")
            return False

        # 230 is "User logged in, proceed" response, ftplib raises an exception on failed login
        if "230" in resp:
            self.logger.debug(f"Host: {self.host} Port: {self.port}")
            self.db.add_host(self.host, self.port, self.welcome_banner)

            cred_id = self.db.add_credential(username, password)

            host_id = self.db.get_hosts(self.host)[0].id
            self.db.add_loggedin_relation(cred_id, host_id)

            if username in ["anonymous", ""]:
                self.logger.success(f"{username}:{process_secret(password)} {highlight('- Anonymous Login!')}")
            else:
                self.logger.success(f"{username}:{process_secret(password)}")

        if self.args.ls:
            # If the default directory is specified, then we will list the current directory
            if self.args.ls == ".":
                files = self.list_directory_full()
                # If files is false, then we encountered an exception
                if not files:
                    return False
                # If there are files, then we can list the files
                self.logger.display("Directory Listing")
                for file in files:
                    self.logger.highlight(file)
            else:
                # If the default directory is not specified, then we will list the specified directory
                self.logger.display(f"Directory Listing for {self.args.ls}")
                # Change to the specified directory
                try:
                    self.conn.cwd(self.args.ls)
                except error_perm as error_message:
                    self.logger.fail(f"Failed to change directory. Response: ({error_message})")
                    self.conn.close()
                    return False
                # List the files in the specified directory
                files = self.list_directory_full()
                for file in files:
                    self.logger.highlight(file)

        if self.args.ls_recurse:
            target_dir = self.args.ls_recurse
            if target_dir != ".":
                try:
                    self.conn.cwd(target_dir)
                except error_perm as error_message:
                    self.logger.fail(f"Failed to change directory. Response: ({error_message})")
                    return False
            self.logger.display(f"Recursive directory listing for {target_dir}")
            for entry in self.recursive_list_directory():
                self.logger.highlight(entry)

        if self.args.get:
            self.get_file(f"{self.args.get}")

        if self.args.get_recurse:
            self.recursive_get_directory(self.args.get_recurse)

        if self.args.put:
            self.put_file(self.args.put[0], self.args.put[1])

        if not self.args.continue_on_success:
            return True

    def disconnect(self):
        self.conn.close()

    def list_directory_full(self):
        # in the future we can use mlsd/nlst if we want, but this gives a full output like `ls -la`
        # ftplib's "dir" prints directly to stdout, and "nlst" only returns the folder name, not full details
        files = []
        try:
            self.conn.retrlines("LIST -a", callback=files.append)
        except error_perm as error_message:
            self.logger.fail(f"Failed to list directory. Response: ({error_message})")
            self.conn.close()
            return False
        except error_temp as e:
            self.logger.fail(e)
            self.conn.close()
            return False
        return files

    def list_entries(self):
        """List (name, is_dir) tuples for the current remote working directory.

        Prefers MLSD (RFC 3659), which gives a structured type=dir/file listing, and
        falls back to parsing LIST output (Unix and Windows/IIS formats) for servers
        that don't support MLSD. Caps how many entries a single directory's listing can
        contribute, so one hostile/crafted directory with a huge number of entries can't
        exhaust memory before the caller's own total-entry cap ever gets a chance to apply.
        """
        entries = []
        try:
            for name, facts in self.conn.mlsd():
                if len(entries) >= MAX_RECURSE_ENTRIES:
                    self.logger.debug(f"MLSD listing exceeded {MAX_RECURSE_ENTRIES} entries, truncating")
                    break
                entry_type = facts.get("type", "")
                if name in (".", "..") or entry_type in ("cdir", "pdir"):
                    continue
                entries.append((name, entry_type == "dir"))
            return entries
        except Exception as e:
            # Any failure (unsupported command, malformed response, ...) falls back to LIST
            self.logger.debug(f"MLSD unavailable ({e}), falling back to LIST")

        # retrlines has no early-abort hook, so once truncated we keep draining the data
        # connection (discarding lines) rather than buffering them, to stay bounded in
        # memory while still letting the underlying FTP transfer finish cleanly
        lines = []

        def collect(line):
            if len(lines) < MAX_RECURSE_ENTRIES:
                lines.append(line)

        try:
            self.conn.retrlines("LIST", callback=collect)
        except (error_perm, error_temp) as e:
            self.logger.debug(f"LIST failed: {e}")
            return []

        if len(lines) >= MAX_RECURSE_ENTRIES:
            self.logger.debug(f"LIST listing exceeded {MAX_RECURSE_ENTRIES} entries, truncating")

        for line in lines:
            parsed = parse_list_line(line)
            if parsed is None:
                self.logger.debug(f"Could not parse LIST line: {line!r}")
                continue
            name, is_dir = parsed
            if name in (".", ".."):
                continue
            entries.append((name, is_dir))
        return entries

    def walk_remote_tree(self, rel_parts=(), depth=0, visited=None, entry_count=None):
        """Recursively walk the remote directory tree starting at the current working directory.

        Yields (rel_parts, is_dir) tuples, where rel_parts is a tuple of sanitized path
        components relative to the directory the walk started in. The connection's cwd is
        used to descend into subdirectories and is always restored before returning, so
        callers get the connection back in the directory they handed it to this method in.

        Guards against pathological/hostile trees:
          - a visited-set of the server-reported canonical path of every directory entered,
            so a symlink (or any other) loop can't cause infinite recursion
          - a hard depth cap (self.args.max_recurse_depth, itself capped) as a second layer
            of defense in case canonical paths don't line up the way we expect
          - a hard cap on the total number of entries processed, to bound memory/time against
            an extremely large or crafted listing
        One subdirectory that can't be listed, entered, or restored from doesn't abort the
        walk of its siblings - it's logged and skipped.
        """
        if visited is None:
            visited = set()
        if entry_count is None:
            entry_count = [0]

        max_depth = min(getattr(self.args, "max_recurse_depth", 50) or 50, MAX_RECURSE_DEPTH_CEILING)
        if depth > max_depth:
            self.logger.debug(f"Max recursion depth ({max_depth}) reached at /{'/'.join(rel_parts)}, not descending further")
            return

        try:
            parent_pwd = self.conn.pwd()
        except Exception as e:
            self.logger.debug(f"Could not determine current directory: {e}")
            parent_pwd = None

        try:
            entries = self.list_entries()
        except Exception as e:
            self.logger.debug(f"Failed to list /{'/'.join(rel_parts)}: {e}")
            return

        for name, is_dir in entries:
            if not is_safe_entry_name(name):
                self.logger.debug(f"Skipping unsafe entry name: {name!r}")
                continue

            entry_count[0] += 1
            if entry_count[0] > MAX_RECURSE_ENTRIES:
                self.logger.fail(f"Recursive walk exceeded {MAX_RECURSE_ENTRIES} entries, aborting the remainder to bound resource use")
                return

            entry_rel = (*rel_parts, name)

            if not is_dir:
                yield entry_rel, False
                continue

            try:
                self.conn.cwd(name)
                canonical = self.conn.pwd()
            except Exception as e:
                self.logger.debug(f"Could not enter directory /{'/'.join(entry_rel)}: {e}")
                continue

            yield entry_rel, True

            if canonical in visited:
                self.logger.debug(f"Skipping already-visited directory {canonical} (symlink loop guard)")
            else:
                visited.add(canonical)
                yield from self.walk_remote_tree(entry_rel, depth + 1, visited, entry_count)

            if parent_pwd is not None:
                try:
                    self.conn.cwd(parent_pwd)
                except Exception as e:
                    self.logger.fail(f"Failed to restore directory to {parent_pwd} after walking /{'/'.join(entry_rel)}: {e}, stopping recursive walk")
                    return

    def recursive_list_directory(self):
        """Recursively list the current remote working directory, returning display lines."""
        lines = []
        try:
            start_dir = self.conn.pwd()
        except Exception:
            start_dir = None

        # Seed the visited-set with the starting directory itself, so a symlink loop
        # that leads back to where the walk began is caught too, not just inner loops
        initial_visited = {start_dir} if start_dir is not None else None
        try:
            for rel_parts, is_dir in self.walk_remote_tree(visited=initial_visited):
                path = "/".join(rel_parts)
                lines.append(f"{path}/" if is_dir else path)
        finally:
            if start_dir is not None:
                try:
                    self.conn.cwd(start_dir)
                except Exception as e:
                    self.logger.debug(f"Failed to restore starting directory {start_dir}: {e}")
        return lines

    def recursive_get_directory(self, remote_dir):
        """Recursively download remote_dir into a local folder of the same (sanitized) name."""
        try:
            self.conn.cwd(remote_dir)
        except Exception as error_message:
            self.logger.fail(f"Failed to change directory. Response: ({error_message})")
            return False

        local_root = os.path.basename(remote_dir.rstrip("/"))
        if not is_safe_entry_name(local_root):
            local_root = "ftp_download"

        try:
            os.makedirs(local_root, exist_ok=True)
        except OSError as e:
            self.logger.fail(f"Failed to create local directory {local_root}: {e}")
            return False

        self.logger.display(f"Recursively downloading {remote_dir} to ./{local_root}")

        try:
            start_dir = self.conn.pwd()
        except Exception:
            start_dir = None

        downloaded, failed = 0, 0
        try:
            # Set binary mode once up front for the whole recursive pull, rather than per file
            if self.conn.encoding == "utf-8":
                self.conn.sendcmd("TYPE I")

            # Seed the visited-set with the starting directory itself, so a symlink loop
            # that leads back to where the walk began is caught too, not just inner loops
            initial_visited = {start_dir} if start_dir is not None else None
            for rel_parts, is_dir in self.walk_remote_tree(visited=initial_visited):
                local_path = os.path.join(local_root, *rel_parts)
                if is_dir:
                    try:
                        os.makedirs(local_path, exist_ok=True)
                    except OSError as e:
                        failed += 1
                        self.logger.fail(f"Failed to create local directory {local_path}: {e}")
                    continue

                remote_name = rel_parts[-1]
                try:
                    # One failing file shouldn't abort the rest of the recursive pull
                    if self.get_file(remote_name, dest_path=local_path, ensure_binary=False):
                        downloaded += 1
                    else:
                        failed += 1
                except Exception as e:
                    failed += 1
                    self.logger.fail(f"Failed to download /{'/'.join(rel_parts)}: {e}")
        finally:
            if start_dir is not None:
                try:
                    self.conn.cwd(start_dir)
                except Exception as e:
                    self.logger.debug(f"Failed to restore starting directory {start_dir}: {e}")

        self.logger.display(f"Recursive download complete: {downloaded} file(s) downloaded, {failed} failed")
        return failed == 0

    def get_file(self, filename, dest_path=None, ensure_binary=True):
        # dest_path lets callers (e.g. the recursive downloader) choose exactly where the
        # file lands locally; otherwise it's dropped in the cwd under its remote basename
        try:
            if dest_path is None:
                downloaded_file = filename.split("/")[-1]
            else:
                downloaded_file = dest_path
                parent_dir = os.path.dirname(downloaded_file)
                if parent_dir:
                    os.makedirs(parent_dir, exist_ok=True)
            # Check if the current connection is ASCII (ASCII does not support .size())
            if ensure_binary and self.conn.encoding == "utf-8":
                # Switch the connection to binary
                self.conn.sendcmd("TYPE I")
            # Attempt to download the file
            with open(downloaded_file, "wb") as f:
                self.conn.retrbinary(f"RETR {filename}", f.write)
        except error_perm as error_message:
            self.logger.fail(f"Failed to download the file. Response: ({error_message})")
            return False
        except FileNotFoundError:
            self.logger.fail("Failed to download the file. Response: (No such file or directory.)")
            return False
        except OSError as e:
            self.logger.fail(f"Failed to download the file. Local filesystem error: {e}")
            return False
        # Check if the file was downloaded
        if os.path.isfile(downloaded_file):
            self.logger.success(f"Downloaded: {filename}")
            return True
        else:
            self.logger.fail(f"Failed to download: {filename}")
            return False

    def put_file(self, local_file, remote_file):
        try:
            # Attempt to upload the file
            with open(local_file, "rb") as f:
                self.conn.storbinary(f"STOR {remote_file}", f)
        except error_perm as error_message:
            self.logger.fail(f"Failed to upload file. Response: ({error_message})")
            return False
        except FileNotFoundError:
            self.logger.fail(f"Failed to upload file. {local_file} does not exist locally.")
            return False
        # Check if the file was uploaded
        if self.conn.size(remote_file) is not None:
            self.logger.success(f"Uploaded: {local_file} to {remote_file}")
        else:
            self.logger.fail(f"Failed to upload: {local_file} to {remote_file}")

    def cat(self):
        # Extract the filename from the path
        remote_file = self.args.cat
        try:
            # Check if the current connection is ASCII (ASCII does not support .size())
            if self.conn.encoding == "utf-8":
                # Switch the connection to binary
                self.conn.sendcmd("TYPE I")
            # Attempt to get the file content
            buf = BytesIO()
            self.conn.retrbinary(f"RETR {remote_file}", buf.write)
        except error_perm as error_message:
            self.logger.fail(f"Failed to get file content. Response: ({error_message})")
            return False
        except FileNotFoundError:
            self.logger.fail("Failed to get file content. Response: (No such file or directory.)")
            return False

        try:
            for line in buf.getvalue().decode().splitlines():
                self.logger.highlight(line)
        except UnicodeDecodeError as e:
            self.logger.fail(f"File is not in UTF-8: {e}")

    def supported_commands(self):
        raw_supported_commands = self.conn.sendcmd("HELP")
        supported_commands = [item for sublist in (x.split() for x in raw_supported_commands.split("\n")[1:-1]) for item in sublist]
        self.logger.debug(f"Supported commands: {supported_commands}")
        return supported_commands
