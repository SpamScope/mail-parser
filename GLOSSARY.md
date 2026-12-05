# Mail forensic evidence

Language used when describing the evidence recovered from an email.

## Language

**Original evidence**:
The message headers, MIME structure and payloads received for analysis, before
display decoding or recovery.

**Recovered value**:
A usable interpretation of damaged message content that remains distinguishable
from its original evidence.

**Container representation**:
A textual copy of the content enclosed by a multipart or attached message,
which can overlap the evidence in its child attachments.

**Partial recovery**:
A result containing the safely recovered content and explicit diagnostics for
representations that could not be produced within the analysis budget.

## Structure

**MIME part**:
One entity of the message body as delimited on the wire: either a container
enclosing other parts or a leaf carrying content.

**MIME tree**:
The nesting of the MIME parts of a message as found in the original evidence,
containers included, with identified recovered parts marked separately.
_Avoid_: Graph, body structure

**Hop**:
One transfer of the message between two servers, as declared by a single
trace header.

**Delivery path**:
The ordered sequence of hops a message declares, first hop first. It is the
sender's and relays' claim, not a verified route.
_Avoid_: Route, graph

**Sender address**:
The network address a receiving server found for the client that handed it the
message, as that server declares it in its own hop. A hop that names two
different addresses declares none.
_Avoid_: Sender IP of the message, origin IP

**Identity text**:
Text of a hop that the receiving server copied from what the sender said of
itself: the greeting name, the authenticated user, the certificate name, the
reverse name. It is evidence of the claim, never a sender address.
_Avoid_: Client info

**Message structure**:
The combined view of a message: its main headers, its delivery path and its
MIME tree. The delivery path and the MIME tree are separate structures with no
links between them.
_Avoid_: Graph, email graph

## Attachments

**Declared filename**:
The name a MIME part gives to its content in the message. It is the sender's
text and part of the original evidence.
_Avoid_: Real name, original name

**Name on disk**:
The name under which an attachment is stored when the attachments of a message
are written to a directory. It can differ from the declared filename, and two
attachments of one message never share one, on any filesystem: it is the
filesystem, not the spelling, that says whether two names are one.
_Avoid_: Output name, final name

## Security

**Message defect**:
A violation of email standards found in the analysed message itself; it is
evidence to report, not a flaw in the library.
_Avoid_: Bug, vulnerability

**Parser vulnerability**:
A flaw in the library that lets attacker-controlled message content crash,
exhaust, mislead or escape the parser. Output that diverges from the original
evidence is one only when no diagnostic reports the divergence and it conceals
content the recipient receives.
_Avoid_: Defect, security bug
