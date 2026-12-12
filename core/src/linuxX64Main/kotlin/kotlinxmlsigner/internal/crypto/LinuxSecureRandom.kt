package kotlinxmlsigner.internal.crypto

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import platform.linux.SYS_getrandom
import platform.posix.EINTR
import platform.posix.errno
import platform.posix.syscall

// Linux guarantees complete reads up to this size once the randomness source is ready.
private const val GETRANDOM_CHUNK_SIZE = 256

@OptIn(ExperimentalForeignApi::class)
internal actual fun secureRandomBytes(size: Int): ByteArray =
    secureRandomBuffer(size) { bytes ->
        bytes.usePinned { pinned ->
            var offset = 0
            while (offset < size) {
                val count = minOf(size - offset, GETRANDOM_CHUNK_SIZE).toLong()
                // The Kotlin/Native Linux sysroot predates the libc getrandom wrapper.
                val read = syscall(SYS_getrandom.toLong(), pinned.addressOf(offset), count, 0L)
                if (read == -1L && errno == EINTR) {
                    continue
                }
                check(read in 1L..count) { "getrandom failed." }
                offset += read.toInt()
            }
        }
    }
