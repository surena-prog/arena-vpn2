package com.arena.vpn.data

import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption

private fun tempPrefix(target: File): String {
    val name = target.name.ifBlank { "file" }
    return ".$name.".padEnd(3, '_')
}

/** Publishes a fully-written staging file without touching the current target on failure. */
private fun publishStagedFile(staged: File, target: File): Boolean {
    val atomicMove = runCatching {
        Files.move(
            staged.toPath(),
            target.toPath(),
            StandardCopyOption.ATOMIC_MOVE,
            StandardCopyOption.REPLACE_EXISTING
        )
    }.isSuccess
    if (atomicMove) return true

    // Both paths are in the target directory, so this fallback cannot cross filesystems. Unlike a
    // direct FileOutputStream(target), a failed rename leaves the previous target intact.
    if (staged.renameTo(target)) return true

    // Some filesystems reject replacement of an existing destination on the first rename. Copy to
    // a second same-directory staging file, sync it, then attempt publication; never copy over the
    // live target itself.
    val parent = target.parentFile ?: File(".")
    val partial = runCatching {
        File.createTempFile(tempPrefix(target), ".copy", parent)
    }.getOrNull() ?: return false
    try {
        FileOutputStream(partial).use { output ->
            staged.inputStream().use { input -> input.copyTo(output) }
            output.flush()
            runCatching { output.fd.sync() }
        }
        val copiedMove = runCatching {
            Files.move(
                partial.toPath(),
                target.toPath(),
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING
            )
        }.isSuccess
        return copiedMove || partial.renameTo(target)
    } finally {
        runCatching { partial.delete() }
    }
}

/**
 * Writes bytes to a unique same-directory temporary file, syncs it, and only then publishes it.
 *
 * The publisher is injectable so failure behavior can be tested without depending on filesystem
 * permission bits (which are ignored by some CI/container users). Production callers use the
 * shared [AtomicFiles] instance.
 */
internal class AtomicFileWriter(
    private val publish: (staged: File, target: File) -> Boolean = ::publishStagedFile
) {
    fun writeUtf8(target: File, content: String): Boolean =
        write(target, content.toByteArray(Charsets.UTF_8))

    fun write(target: File, content: ByteArray): Boolean = runCatching {
        val parent = target.parentFile ?: File(".")
        if (!parent.exists() && !parent.mkdirs() && !parent.isDirectory) return@runCatching false

        val staged = File.createTempFile(tempPrefix(target), ".tmp", parent)
        try {
            FileOutputStream(staged).use { output ->
                output.write(content)
                output.flush()
                runCatching { output.fd.sync() }
            }
            publish(staged, target)
        } finally {
            runCatching { staged.delete() }
        }
    }.getOrDefault(false)
}

/** Shared production writer for profile, runtime, and network-cache JSON files. */
internal object AtomicFiles {
    private val writer = AtomicFileWriter()

    fun writeUtf8(target: File, content: String): Boolean = writer.writeUtf8(target, content)
    fun write(target: File, content: ByteArray): Boolean = writer.write(target, content)
}
