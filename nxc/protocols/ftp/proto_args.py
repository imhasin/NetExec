from nxc.helpers.args import DisplayDefaultsNotNone


def proto_args(parser, parents):
    ftp_parser = parser.add_parser("ftp", help="own stuff using FTP", parents=parents, formatter_class=DisplayDefaultsNotNone)
    ftp_parser.add_argument("--port", type=int, default=21, help="FTP port")

    cgroup = ftp_parser.add_argument_group("File Operations")
    cgroup.add_argument("--ls", metavar="DIRECTORY", nargs="?", const=".", help="List all files (including hidden) in the directory")
    cgroup.add_argument("--ls-recurse", "-R", metavar="DIRECTORY", nargs="?", const=".", help="Recursively list all files and directories under DIRECTORY")
    cgroup.add_argument("--cat", metavar="FILE", help="Display the contents of a file. Example: --cat /path/to/file")
    cgroup.add_argument("--get", metavar="FILE", help="Download a file")
    cgroup.add_argument("--get-recurse", metavar="DIRECTORY", help="Recursively download DIRECTORY and all its contents into a local folder of the same name")
    cgroup.add_argument("--put", metavar=("LOCAL_FILE", "REMOTE_FILE"), nargs=2, help="Upload a file")
    cgroup.add_argument("--max-recurse-depth", type=int, default=50, help="Maximum directory depth to descend when using --ls-recurse/--get-recurse")
    return parser
