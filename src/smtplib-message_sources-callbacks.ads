--  Smtplib.Message_Sources.Callbacks -- the caller-supplied provider content
--  source (section 20).
--
--  The caller implements Content_Provider.Fill; the Callback_Source adapts it to
--  the Content_Source interface. Two safety properties are load-bearing.
--
--  Any exception the provider raises is caught at this adapter boundary and
--  translated into a structured Read_Failed (Callback_Domain); the exception
--  never escapes the source (invariant CORE-001).
--
--  The adapter demands progress (SRC-002): while the provider is not finished it
--  must deliver at least one octet per Fill. A zero-octet, not-finished Fill is
--  reported as a Read_Failed rather than being retried forever, so a source can
--  never spin on endless empty successful reads.
package Smtplib.Message_Sources.Callbacks is

   pragma Preelaborate;

   ---------------------------------------------------------------------------
   --  The provider the caller implements
   ---------------------------------------------------------------------------

   --  A caller-supplied octet provider. Limited: one logical owner.
   type Content_Provider is limited interface;

   --  Fill Into with the next octets. Set Last to the index of the last octet
   --  written (Into'First - 1 for none). Set Finished when no further octets
   --  will ever be produced. While Finished is False at least one octet must be
   --  produced; a zero-octet non-final fill is treated by the adapter as a
   --  provider fault. The provider may raise any exception; the adapter catches
   --  and translates it.
   --  @param Provider The provider, advanced in place.
   --  @param Into The buffer to fill.
   --  @param Last The index of the last octet written (Into'First - 1 if none).
   --  @param Finished True when the provider has produced its last octets.
   procedure Fill
     (Provider : in out Content_Provider;
      Into     : out Octet_Array;
      Last     : out Natural;
      Finished : out Boolean) is abstract;

   ---------------------------------------------------------------------------
   --  The callback content source
   ---------------------------------------------------------------------------

   --  A Single_Use content source that pulls octets from a caller provider.
   --  Unknown size, volatile content, not seekable.
   type Callback_Source
     (Provider : not null access Content_Provider'Class) is
     limited new Content_Source with private;

   overriding function Capabilities
     (Src : Callback_Source) return Source_Capabilities;
   overriding procedure Open
     (Src     : in out Callback_Source;
      Context : Operation_Context;
      Result  : out Open_Outcome);
   overriding procedure Read
     (Src    : in out Callback_Source;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome);
   overriding procedure Close (Src : in out Callback_Source);
   overriding function Last_Error
     (Src : Callback_Source) return Smtplib.Errors.Error;

private

   type Failure_State is (No_Failure, Provider_Raised, No_Progress);

   type Callback_Source
     (Provider : not null access Content_Provider'Class) is
     limited new Content_Source with record
      Ever_Opened : Boolean       := False;
      Opened      : Boolean       := False;
      Finished    : Boolean       := False;
      Failure     : Failure_State := No_Failure;
   end record;

end Smtplib.Message_Sources.Callbacks;
