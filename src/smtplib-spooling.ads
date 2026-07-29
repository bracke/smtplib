--  Smtplib.Spooling -- bounded spooling and message sealing (section 26).
--
--  Spooling captures a serialized message's octets into a bounded store so the
--  message can be re-read byte-identically. Its purpose is to upgrade a
--  single-use content source to a REPEATABLE one (for a retry), to determine an
--  exact size, and to freeze a byte-stable SEALED message (invariant SER-004).
--
--  A spool is an octet sink you serialize INTO, then read back as a
--  Content_Source. The concrete store is Sealed_Message: Seal serializes the
--  message once into the store (in memory, or -- past a threshold -- into a
--  secure temporary file) and freezes it. The frozen store is a Random_Access,
--  exact-size, stable Content_Source: re-reads are byte-identical and NEVER
--  re-serialize, refold, regenerate MIME boundaries, or change a transfer
--  encoding -- the bytes are captured, nothing is recomputed. This realizes the
--  Phase-8 spool-source shape (Message_Sources.Spooling) as a concrete store.
--
--  HOST I/O: this is the only spooling unit permitted to perform host file I/O
--  (Ada.Streams.Stream_IO, Ada.Directories), isolated here exactly as the
--  file-backed content source and file sink isolate it; the core boundary audit
--  in tools/check_smtplib exempts this unit alone. FILE spooling writes the
--  message content -- including body and attachments -- to disk; a caller that
--  chooses a file backend is choosing to persist message content.
--
--  SECURITY (file backends): spool files are created in a configured spool
--  directory (never the current working directory) under an unpredictable name
--  derived from the injected Random_Source, with exclusive create-new-or-fail
--  semantics (a spool never clobbers an existing path), and are unlinked
--  deterministically when the store is disposed or finalized -- on success and
--  on failure alike, so no spool file is ever leaked. Spool bookkeeping records
--  only sizes and an opaque file basename; it never embeds the subject,
--  addresses, credentials, or a full source path.
--
--  Spooling is DISABLED unless explicitly configured (section 4 security
--  defaults): a plain submission does not spool. A policy built by one of the
--  constructors below is "permitted"; the default No_Spooling policy is not, and
--  Seal refuses it.
--
--  Errors are values, never exceptions (invariant CORE-001): Seal reports a
--  Seal_Outcome and every failure path cleans up.
private with Ada.Streams.Stream_IO;
with Ada.Finalization;
with Smtplib.Errors;
with Smtplib.Extensions;
with Smtplib.Limits;
with Smtplib.Messages;
with Smtplib.Message_Sources;
with Smtplib.Serialization;
with Smtplib.Text;

package Smtplib.Spooling is

   --  Not Preelaborate: this unit depends on Ada.Streams.Stream_IO and
   --  Ada.Directories, which are not preelaborable. The impurity is confined
   --  here (the sole spooling unit that touches the filesystem).

   subtype Content_Source is Smtplib.Message_Sources.Content_Source;

   ---------------------------------------------------------------------------
   --  Spool backends and policy
   ---------------------------------------------------------------------------

   --  Where a spool keeps the captured octets:
   --    Memory_Only      -- a bounded in-memory buffer only; never touches disk.
   --    File_Only        -- a secure temporary file only.
   --    Memory_Then_File -- DEFAULT: buffer in memory, then spill to a file past
   --                        a threshold, preserving exact bytes.
   --    Caller_Provided  -- reserved: the caller supplies the store (Seal
   --                        reports Not_Supported in V1).
   type Spool_Backend is
     (Memory_Only, File_Only, Memory_Then_File, Caller_Provided);

   --  An immutable spooling policy. Built by the constructors below (which mark
   --  it permitted) and thereafter only read. The default value is No_Spooling:
   --  not permitted, so Seal refuses it. Bounds come from a Resource_Limits.
   type Spool_Policy is private;

   --  The disabled policy: spooling is not permitted. This is the default, so a
   --  caller must explicitly opt in to spooling.
   No_Spooling : constant Spool_Policy;

   --  A memory-only spool policy bounded by the limits' spool fields.
   --  @param Limits The resource limits (its spool bounds are copied).
   --  @return A permitted memory-only policy.
   function Memory_Spool
     (Limits : Smtplib.Limits.Resource_Limits :=
        Smtplib.Limits.Normal_Submission_Defaults) return Spool_Policy;

   --  A file-only spool policy writing into Directory (never the current
   --  directory), bounded by the limits' spool fields.
   --  @param Directory The spool directory; created spool files live here.
   --  @param Limits The resource limits (its spool bounds are copied).
   --  @return A permitted file-only policy.
   function File_Spool
     (Directory : String;
      Limits    : Smtplib.Limits.Resource_Limits :=
        Smtplib.Limits.Normal_Submission_Defaults) return Spool_Policy;

   --  A memory-then-file spool policy: accumulate in memory up to Threshold
   --  octets, then spill the buffered bytes plus the remaining stream into a
   --  secure temporary file under Directory. A Threshold of zero uses the
   --  limits' Max_In_Memory_Spool_Size.
   --  @param Directory The spool directory used once the buffer spills.
   --  @param Threshold The in-memory spill threshold in octets (0 = from limits).
   --  @param Limits The resource limits (its spool bounds are copied).
   --  @return A permitted memory-then-file policy.
   function Memory_Then_File_Spool
     (Directory : String;
      Threshold : Octet_Count := 0;
      Limits    : Smtplib.Limits.Resource_Limits :=
        Smtplib.Limits.Normal_Submission_Defaults) return Spool_Policy;

   --  The backend a policy selects.
   function Backend (Policy : Spool_Policy) return Spool_Backend;

   --  Whether a policy permits spooling (a constructed policy does; No_Spooling
   --  does not).
   function Is_Permitted (Policy : Spool_Policy) return Boolean;

   --  The configured spool directory (empty for a memory-only policy).
   function Spool_Directory (Policy : Spool_Policy) return String;

   ---------------------------------------------------------------------------
   --  Integrity seam
   ---------------------------------------------------------------------------

   --  The longest digest an integrity check compares.
   Max_Digest_Length : constant := 64;

   subtype Digest_Index is Natural range 0 .. Max_Digest_Length;

   --  A fixed-capacity digest value: the first Length octets of Bytes are the
   --  digest. Compared with predefined equality.
   type Digest_Value is record
      Length : Digest_Index := 0;
      Bytes  : Octet_Array (1 .. Max_Digest_Length) := [others => 0];
   end record;

   --  An injected content-integrity digest. Keeping the digest behind this
   --  limited interface keeps any concrete hash library (cryptolib) OUT of the
   --  runtime spool unit: Seal only calls Update/Finish. The concrete digest is
   --  wired at config/backend time; a test supplies a simple deterministic one.
   type Digest_Sink is limited interface;

   --  Absorb the next octets into the digest.
   --  @param Sink The digest, advanced in place.
   --  @param Data The octets to absorb.
   procedure Update
     (Sink : in out Digest_Sink; Data : Octet_Array) is abstract;

   --  Finish the digest and yield its value.
   --  @param Sink The digest, finished in place.
   --  @param Value The computed digest value.
   procedure Finish
     (Sink : in out Digest_Sink; Value : out Digest_Value) is abstract;

   ---------------------------------------------------------------------------
   --  The sealed message (SER-004)
   ---------------------------------------------------------------------------

   --  A spool that has been serialized once and frozen: an immutable,
   --  byte-stable, repeatable, exact-size Content_Source. Re-reads yield the
   --  identical octet sequence and never re-serialize the source, refold a
   --  header, regenerate a MIME boundary, or change a transfer encoding. It is a
   --  limited controlled value: a spool file it owns is unlinked deterministically
   --  when the value is finalized (or Dispose is called), on success and on
   --  failure. One logical owner; never copied.
   type Sealed_Message is limited new Ada.Finalization.Limited_Controlled
     and Content_Source with private;

   ---------------------------------------------------------------------------
   --  Seal
   ---------------------------------------------------------------------------

   --  The ambient inputs of a seal (clock, deadline, cancellation), reused from
   --  the serializer.
   subtype Seal_Context is Smtplib.Serialization.Serialization_Context;

   --  The outcome of Seal: success (with the sealed size), or a structured error.
   type Seal_Outcome is private;

   --  Whether sealing succeeded.
   function Is_Success (Outcome : Seal_Outcome) return Boolean;

   --  The failure error. Only valid on failure.
   function Error (Outcome : Seal_Outcome) return Smtplib.Errors.Error
     with Pre => not Is_Success (Outcome);

   --  The exact number of octets captured into the spool (only meaningful on
   --  success; equals the sealed message's exact size).
   function Bytes_Sealed (Outcome : Seal_Outcome) return Octet_Count;

   --  Serialize Message once into the spool store Sealed under Policy, freezing
   --  a byte-stable repeatable source (SER-004). The message is serialized
   --  exactly once here; thereafter Sealed re-reads the captured bytes and never
   --  re-serializes. Unpredictable spool-file names come from Random; when Digest
   --  is non-null the captured octets are fed through it and the resulting value
   --  is stored so Verify_Integrity can later detect tampering. Every failure
   --  path (over-limit, serialize failure, file error) unlinks any spool file and
   --  leaves no partial artefact; Sealed is left in a failed state whose Open
   --  reports Open_Failed. A non-permitted Policy (No_Spooling) is refused.
   --  Sealing FILE-backed writes message content, including body and
   --  attachments, to disk.
   --  @param Message The finalized message to seal (read by reference).
   --  @param Plan The serialization plan computed for Message.
   --  @param Policy The spooling policy (must be permitted).
   --  @param Random The injected source of unpredictable octets for file names.
   --  @param Context The ambient clock / deadline / cancellation.
   --  @param Digest An optional integrity digest; null disables the check.
   --  @param Sealed The spool store, filled and frozen (or left failed).
   --  @param Outcome The seal outcome.
   procedure Seal
     (Message : Smtplib.Messages.Finalized_Message;
      Plan    : Smtplib.Serialization.Serialization_Plan;
      Policy  : Spool_Policy;
      Random  : in out Smtplib.Extensions.Random_Source'Class;
      Context : Seal_Context := Smtplib.Serialization.Default_Context;
      Digest  : access Digest_Sink'Class := null;
      Sealed  : in out Sealed_Message;
      Outcome : out Seal_Outcome)
     with Pre => Smtplib.Messages.Is_Finalized (Message);

   ---------------------------------------------------------------------------
   --  Sealed-message accessors and lifecycle
   ---------------------------------------------------------------------------

   --  Whether the store holds a frozen, readable message.
   function Is_Sealed (Sealed : Sealed_Message) return Boolean;

   --  The exact sealed size in octets (zero before a successful Seal).
   function Sealed_Size (Sealed : Sealed_Message) return Octet_Count;

   --  Whether the sealed bytes live in a spool file on disk (versus in memory).
   function Is_File_Backed (Sealed : Sealed_Message) return Boolean;

   --  Whether an integrity digest was captured at seal time.
   function Integrity_Enabled (Sealed : Sealed_Message) return Boolean;

   --  Recompute the digest over the sealed bytes with a fresh Digest of the same
   --  algorithm used at seal time and compare it to the stored value. Result is
   --  True when they match (or when no digest was captured -- nothing to check),
   --  False when the spool has been tampered with. Reads the whole spool once.
   --  @param Sealed The sealed store to verify (its read cursor is used).
   --  @param Digest A fresh digest of the same algorithm used at seal time.
   --  @param Result True when consistent, False on a mismatch.
   procedure Verify_Integrity
     (Sealed : in out Sealed_Message;
      Digest : in out Digest_Sink'Class;
      Result : out Boolean);

   --  Release the store and, when file-backed, unlink its spool file. Idempotent
   --  and robust on error paths; Finalize calls it automatically, so an explicit
   --  Dispose is only needed to reclaim a spool file early.
   --  @param Sealed The store to dispose.
   procedure Dispose (Sealed : in out Sealed_Message);

   ---------------------------------------------------------------------------
   --  Content_Source implementation
   ---------------------------------------------------------------------------

   overriding function Capabilities
     (Src : Sealed_Message) return Smtplib.Message_Sources.Source_Capabilities;
   overriding procedure Open
     (Src     : in out Sealed_Message;
      Context : Smtplib.Message_Sources.Operation_Context;
      Result  : out Smtplib.Message_Sources.Open_Outcome);
   overriding procedure Read
     (Src    : in out Sealed_Message;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Smtplib.Message_Sources.Read_Outcome);
   overriding procedure Close (Src : in out Sealed_Message);
   overriding function Last_Error
     (Src : Sealed_Message) return Smtplib.Errors.Error;

private

   ---------------------------------------------------------------------------
   --  Compile-time storage ceilings (invariant CORE-003)
   ---------------------------------------------------------------------------

   --  The largest in-memory spool buffer. A memory-only spool larger than this
   --  (or larger than the policy's in-memory bound) fails; a memory-then-file
   --  spool spills to a file before reaching it.
   Max_Spool_Memory : constant := 65_536;

   Max_Dir_Length  : constant := 4096;
   Max_Name_Length : constant := 128;

   package Dir_Store  is new Smtplib.Text.Bounded (Max_Dir_Length);
   package Name_Store is new Smtplib.Text.Bounded (Max_Name_Length);

   type Spool_Policy is record
      Permitted  : Boolean       := False;
      Kind       : Spool_Backend := Memory_Then_File;
      Dir        : Dir_Store.Bounded_String := Dir_Store.Empty;
      Max_In_Mem : Octet_Count   := 0;
      Max_Total  : Octet_Count   := 0;
      Max_Files  : Natural       := 0;
      Threshold  : Octet_Count   := 0;
   end record;

   No_Spooling : constant Spool_Policy := (others => <>);

   ---------------------------------------------------------------------------
   --  Failure reasons (mapped to structured errors by Last_Error / Error)
   ---------------------------------------------------------------------------

   type Spool_Failure is
     (No_Failure,
      Not_Permitted,
      Backend_Not_Supported,
      No_Directory,
      Over_Limit,
      Already_Exists,   --  exclusive create refused: the spool path already exists
      File_Error,
      Serialize_Error);

   type Store_State is (Unsealed, Memory_Backed, File_Backed, Failed);

   type Sealed_Message is limited new Ada.Finalization.Limited_Controlled
     and Content_Source with
      record
         State    : Store_State   := Unsealed;
         Failure  : Spool_Failure := No_Failure;
         Total    : Octet_Count   := 0;
         --  Memory backing.
         Mem      : Octet_Array (1 .. Max_Spool_Memory) := [others => 0];
         Mem_Used : Natural       := 0;
         --  File backing (privacy-minimal: directory + opaque basename only).
         Dir       : Dir_Store.Bounded_String  := Dir_Store.Empty;
         Name      : Name_Store.Bounded_String := Name_Store.Empty;
         File_Live : Boolean := False;  --  a spool file exists and needs unlink
         --  Integrity.
         Has_Digest : Boolean      := False;
         Expected   : Digest_Value := (Length => 0, Bytes => [others => 0]);
         --  Read cursor.
         Read_Open   : Boolean := False;
         Cursor      : Natural := 0;   --  memory read position
         Read_Ended  : Boolean := False;
         Read_Handle : Ada.Streams.Stream_IO.File_Type;
      end record;

   overriding procedure Finalize (Sealed : in out Sealed_Message);

   type Seal_Outcome is record
      Ok        : Boolean := False;
      The_Error : Smtplib.Errors.Error;
      Sealed    : Octet_Count := 0;
   end record;

end Smtplib.Spooling;
