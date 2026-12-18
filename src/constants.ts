/**
 * @fileoverview SSH protocol message numbers and named constants (RFC 4253/4252/4254).
 *
 * @author Gregory Mitchell
 * @since 1.0.0
 */

/** SSH message type numbers. */
export const Msg = {
	DISCONNECT: 1,
	IGNORE: 2,
	UNIMPLEMENTED: 3,
	DEBUG: 4,
	SERVICE_REQUEST: 5,
	SERVICE_ACCEPT: 6,
	EXT_INFO: 7,
	KEXINIT: 20,
	NEWKEYS: 21,
	// kex-method-specific range (30-49); for ecdh:
	KEX_ECDH_INIT: 30,
	KEX_ECDH_REPLY: 31,
	USERAUTH_REQUEST: 50,
	USERAUTH_FAILURE: 51,
	USERAUTH_SUCCESS: 52,
	USERAUTH_BANNER: 53,
	// 60 is method-specific: PK_OK for publickey, INFO_REQUEST for keyboard-interactive
	USERAUTH_PK_OK: 60,
	USERAUTH_INFO_REQUEST: 60,
	USERAUTH_INFO_RESPONSE: 61,
	GLOBAL_REQUEST: 80,
	REQUEST_SUCCESS: 81,
	REQUEST_FAILURE: 82,
	CHANNEL_OPEN: 90,
	CHANNEL_OPEN_CONFIRMATION: 91,
	CHANNEL_OPEN_FAILURE: 92,
	CHANNEL_WINDOW_ADJUST: 93,
	CHANNEL_DATA: 94,
	CHANNEL_EXTENDED_DATA: 95,
	CHANNEL_EOF: 96,
	CHANNEL_CLOSE: 97,
	CHANNEL_REQUEST: 98,
	CHANNEL_SUCCESS: 99,
	CHANNEL_FAILURE: 100
} as const;

/** SSH_MSG_CHANNEL_EXTENDED_DATA data type code for stderr. */
export const EXTENDED_DATA_STDERR = 1;

/** The opcode that ends an encoded terminal-modes string (RFC 4254 section 8). */
export const TTY_OP_END = 0;

/**
 * Terminal-mode opcodes for a `pty-req` (RFC 4254 section 8, plus `IUTF8` from RFC 8160),
 * keyed by the POSIX termios name. Control characters take a character code (`255` disables
 * one), flags take `0` or `1`, and the two speeds take a baud rate.
 *
 * @since 1.1.1
 */
export const TerminalMode = {
	// control characters
	/** Interrupt character (sends `SIGINT`). */
	VINTR: 1,
	/** Quit character (sends `SIGQUIT`). */
	VQUIT: 2,
	/** Erases the character left of the cursor. */
	VERASE: 3,
	/** Erases the current input line. */
	VKILL: 4,
	/** End-of-file character. */
	VEOF: 5,
	/** An extra end-of-line character. */
	VEOL: 6,
	/** A second extra end-of-line character. */
	VEOL2: 7,
	/** Resumes paused output (normally Ctrl-Q). */
	VSTART: 8,
	/** Pauses output (normally Ctrl-S). */
	VSTOP: 9,
	/** Suspends the current program (sends `SIGTSTP`). */
	VSUSP: 10,
	/** Delayed suspend character. */
	VDSUSP: 11,
	/** Reprints the current input line. */
	VREPRINT: 12,
	/** Erases the word left of the cursor. */
	VWERASE: 13,
	/** Takes the next character literally. */
	VLNEXT: 14,
	/** Flushes output. */
	VFLUSH: 15,
	/** Switches to a different shell layer. */
	VSWTCH: 16,
	/** Prints a status line. */
	VSTATUS: 17,
	/** Toggles discarding of output. */
	VDISCARD: 18,
	// input flags
	/** Ignores parity errors. */
	IGNPAR: 30,
	/** Marks parity and framing errors. */
	PARMRK: 31,
	/** Checks input parity. */
	INPCK: 32,
	/** Strips the 8th bit of input characters. */
	ISTRIP: 33,
	/** Maps NL to CR on input. */
	INLCR: 34,
	/** Ignores CR on input. */
	IGNCR: 35,
	/** Maps CR to NL on input. */
	ICRNL: 36,
	/** Maps uppercase to lowercase on input. */
	IUCLC: 37,
	/** Enables output flow control. */
	IXON: 38,
	/** Lets any character restart stopped output. */
	IXANY: 39,
	/** Enables input flow control. */
	IXOFF: 40,
	/** Rings the bell when the input queue is full. */
	IMAXBEL: 41,
	/** Input is UTF-8, so erasing removes whole characters (RFC 8160). */
	IUTF8: 42,
	// local flags
	/** Enables the interrupt, quit, and suspend characters. */
	ISIG: 50,
	/** Canonical (line-by-line) input. */
	ICANON: 51,
	/** Uppercase-only terminal: escapes uppercase with a backslash. */
	XCASE: 52,
	/** Echoes input characters. */
	ECHO: 53,
	/** Visually erases characters. */
	ECHOE: 54,
	/** Echoes a newline after the kill character. */
	ECHOK: 55,
	/** Echoes NL even when `ECHO` is off. */
	ECHONL: 56,
	/** Does not flush queues after an interrupt. */
	NOFLSH: 57,
	/** Stops background jobs that write to the terminal. */
	TOSTOP: 58,
	/** Enables implementation-defined input processing. */
	IEXTEN: 59,
	/** Echoes control characters as `^X`. */
	ECHOCTL: 60,
	/** Visually erases the line on kill. */
	ECHOKE: 61,
	/** Retypes pending input. */
	PENDIN: 62,
	// output flags
	/** Enables output processing. */
	OPOST: 70,
	/** Maps lowercase to uppercase on output. */
	OLCUC: 71,
	/** Maps NL to CR-NL on output. */
	ONLCR: 72,
	/** Maps CR to NL on output. */
	OCRNL: 73,
	/** Outputs no CR at column 0. */
	ONOCR: 74,
	/** NL also performs a CR on output. */
	ONLRET: 75,
	// control flags
	/** 7-bit characters. */
	CS7: 90,
	/** 8-bit characters. */
	CS8: 91,
	/** Enables parity. */
	PARENB: 92,
	/** Uses odd parity (even when unset). */
	PARODD: 93,
	// speeds
	/** Input baud rate. */
	TTY_OP_ISPEED: 128,
	/** Output baud rate. */
	TTY_OP_OSPEED: 129
} as const;

/** Disconnect reason codes (RFC 4253 section 11.1), the ones we surface. */
export const Disconnect = {
	PROTOCOL_ERROR: 2,
	SERVICE_NOT_AVAILABLE: 7,
	HOST_KEY_NOT_VERIFIABLE: 9,
	CONNECTION_LOST: 10,
	BY_APPLICATION: 11,
	AUTH_CANCELLED_BY_USER: 13,
	NO_MORE_AUTH_METHODS_AVAILABLE: 14
} as const;

/** The local identification string sent during version exchange. */
export const CLIENT_IDENTIFICATION = 'SSH-2.0-edgeport_1.0';

/** The identification string an SSH server sends during version exchange. */
export const SERVER_IDENTIFICATION = 'SSH-2.0-edgeport_1.2';
