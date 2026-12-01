import java.nio.file.Files
import java.nio.file.Paths

// Generates a deliberately truncated/corrupt DER payload to verify responder resilience
long threadId = Thread.currentThread().getId()
String badPath = "/dev/shm/ocsp-malformed-${threadId}.der"
byte[] corruptDer = [0x30, 0x06, 0x02, 0x01, 0x7F, (byte) 0xFF] as byte[]
Files.write(Paths.get(badPath), corruptDer)
vars.put('malformedReqFilePath', badPath)
