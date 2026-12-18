/**
 * @fileoverview The SFTP version 3 constants (draft-ietf-secsh-filexfer-02) the client and the
 * server share.
 *
 * @author Gregory Mitchell
 * @since 1.0.0
 */

/** SFTP packet types. */
export const Pkt = {
	/** Client hello that carries its protocol version. */
	INIT: 1,
	/** Server hello that carries the version it will speak. */
	VERSION: 2,
	/** Opens a file. */
	OPEN: 3,
	/** Closes a handle. */
	CLOSE: 4,
	/** Reads from a file handle. */
	READ: 5,
	/** Writes to a file handle. */
	WRITE: 6,
	/** Reads attributes of a path without following a final symbolic link. */
	LSTAT: 7,
	/** Reads attributes of an open handle. */
	FSTAT: 8,
	/** Sets attributes of a path. */
	SETSTAT: 9,
	/** Sets attributes of an open handle. */
	FSETSTAT: 10,
	/** Opens a directory for listing. */
	OPENDIR: 11,
	/** Reads entries from a directory handle. */
	READDIR: 12,
	/** Removes a file. */
	REMOVE: 13,
	/** Creates a directory. */
	MKDIR: 14,
	/** Removes a directory. */
	RMDIR: 15,
	/** Resolves a path to an absolute one. */
	REALPATH: 16,
	/** Reads attributes of a path, following symbolic links. */
	STAT: 17,
	/** Renames a path. */
	RENAME: 18,
	/** Reads the target of a symbolic link. */
	READLINK: 19,
	/** Creates a symbolic link. */
	SYMLINK: 20,
	/** Reply that carries a status code. */
	STATUS: 101,
	/** Reply that carries a handle. */
	HANDLE: 102,
	/** Reply that carries file data. */
	DATA: 103,
	/** Reply that carries directory entries or a path. */
	NAME: 104,
	/** Reply that carries file attributes. */
	ATTRS: 105,
	/** Vendor extension request. */
	EXTENDED: 200,
	/** Vendor extension reply. */
	EXTENDED_REPLY: 201
} as const;

/** SFTP open flags. */
export const PFlags = {
	/** Open for reading. */
	READ: 0x1,
	/** Open for writing. */
	WRITE: 0x2,
	/** Writes go to the end of the file. */
	APPEND: 0x4,
	/** Create the file when it does not exist. */
	CREAT: 0x8,
	/** Truncate an existing file to zero length. */
	TRUNC: 0x10,
	/** With `CREAT`, fail when the file exists. */
	EXCL: 0x20
};

/** SFTP status codes. */
export const Status = {
	/** The request succeeded. */
	OK: 0,
	/** A read reached the end of the file or directory. */
	EOF: 1,
	/** The path does not exist. */
	NO_SUCH_FILE: 2,
	/** The user lacks permission. */
	PERMISSION_DENIED: 3,
	/** The request failed for a reason without its own code. */
	FAILURE: 4,
	/** The request was malformed. */
	BAD_MESSAGE: 5,
	/** There is no connection to the server. */
	NO_CONNECTION: 6,
	/** The connection to the server was lost. */
	CONNECTION_LOST: 7,
	/** The server does not support the operation. */
	OP_UNSUPPORTED: 8
};

/** SFTP attribute flags. */
export const Attr = {
	/** The attributes carry a size. */
	SIZE: 0x1,
	/** The attributes carry a user id and a group id. */
	UIDGID: 0x2,
	/** The attributes carry permission bits. */
	PERMISSIONS: 0x4,
	/** The attributes carry an access time and a modification time. */
	ACMODTIME: 0x8,
	/** The attributes carry extended name and value pairs. */
	EXTENDED: 0x80000000
};
