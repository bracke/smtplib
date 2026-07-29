--  Smtplib.Message_Sources.Spooling -- the spool-backed content source SHAPE
--  (section 20).
--
--  A durable spool (a memory or disk store that captures a Single_Use source so
--  it can be replayed for a retry) is built in Phase 12. This unit declares only
--  the boundary between the spool store and the streaming abstraction: the
--  Spool_Handle interface a concrete store implements, and the Spool_Source that
--  adapts such a handle to a Content_Source. A spool-backed source is repeatable
--  and knows its size exactly, which is the whole point of spooling.
--
--  Phase 12 supplies the concrete store implementing Spool_Handle; nothing here
--  performs any storage of its own.
package Smtplib.Message_Sources.Spooling is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  The handle a concrete spool store provides (completed in Phase 12)
   ---------------------------------------------------------------------------

   --  A replayable durable store of a message's octets. Limited: one owner.
   type Spool_Handle is limited interface;

   --  The exact number of spooled octets.
   --  @param Handle The spool handle.
   --  @return The spooled size in octets.
   function Spooled_Size (Handle : Spool_Handle) return Octet_Count
      is abstract;

   --  Reposition the handle to the start so the octets can be replayed. Ok is
   --  False if the store could not rewind (a failed source reports it here).
   --  @param Handle The handle, repositioned in place.
   --  @param Ok True when the handle is positioned at the start.
   procedure Rewind (Handle : in out Spool_Handle; Ok : out Boolean)
      is abstract;

   --  Fetch the next spooled octets into Into. Set Last to the last index
   --  filled (Into'First - 1 for none), Ended when the spool is exhausted, and
   --  Ok False on a store failure. While not Ended at least one octet must be
   --  produced (the source adapter enforces SRC-002 over this).
   --  @param Handle The handle, advanced in place.
   --  @param Into The buffer to fill.
   --  @param Last The last index filled (Into'First - 1 if none).
   --  @param Ended True when the spool has no more octets.
   --  @param Ok False on a store failure.
   procedure Fetch
     (Handle : in out Spool_Handle;
      Into   : out Octet_Array;
      Last   : out Natural;
      Ended  : out Boolean;
      Ok     : out Boolean) is abstract;

   --  Release the handle's resources. Idempotent.
   --  @param Handle The handle, released in place.
   procedure Release (Handle : in out Spool_Handle) is abstract;

   ---------------------------------------------------------------------------
   --  The spool-backed source
   ---------------------------------------------------------------------------

   --  A Random_Access, exact-size, stable content source over a spool handle.
   type Spool_Source
     (Handle : not null access Spool_Handle'Class) is
     limited new Content_Source with private;

   overriding function Capabilities
     (Src : Spool_Source) return Source_Capabilities;
   overriding procedure Open
     (Src     : in out Spool_Source;
      Context : Operation_Context;
      Result  : out Open_Outcome);
   overriding procedure Read
     (Src    : in out Spool_Source;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome);
   overriding procedure Close (Src : in out Spool_Source);
   overriding function Last_Error
     (Src : Spool_Source) return Smtplib.Errors.Error;

private

   type Spool_Source
     (Handle : not null access Spool_Handle'Class) is
     limited new Content_Source with record
      Opened : Boolean := False;
      Ended  : Boolean := False;
      Failed : Boolean := False;
   end record;

end Smtplib.Message_Sources.Spooling;
