with Ada.Streams;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with Ada.Unchecked_Deallocation;

with SSL;
with SSL.Blocking;
with SSL.Channel_Bindings;
with SSL.Cipher_Suites;
with SSL.Clients;
with SSL.Clocks;
with SSL.Configurations;
with SSL.Connection_Metadata;
with SSL.Connections;
with SSL.Credentials;
with SSL.Errors;
with SSL.Limits;
with SSL.Server_Names;
with SSL.Transports;
with SSL.Trust;
with SSL.Versions;

package body Smtplib.Backends.Ssllib_Tls is
   use type Ada.Streams.Stream_Element_Offset;
   use type Network.Connections.Connection_Reference;
   use type SSL.Errors.Error_Category;
   use type Smtplib.Tls.Tls_Version;

   --  How long a handshake, a read or a write may take.
   --
   --  The stack's own Operation_Context carries a deadline, but it is a
   --  Clocks value this package cannot convert into `ssllib`'s monotonic
   --  deadline without reaching into another backend's clock. So the bound
   --  here is a ceiling rather than the caller's deadline, and it is stated
   --  rather than left implicit: no correct peer meets it, and a peer that
   --  does was never going to finish.
   Operation_Timeout_MS : constant := 60_000;

   ---------------------------------------------------------------------------
   --  The transport `ssllib` is handed
   ---------------------------------------------------------------------------

   --  `ssllib` performs no input or output. It is given this, which is the
   --  stack's own plaintext connection, so the octets go out through whatever
   --  network backend the application wired -- sockets, a scripted double, or
   --  anything else that implements Connection.
   type Plaintext_Transport is limited new SSL.Transports.Transport with record
      Under  : Network.Connections.Connection_Reference;
      Closed : Boolean := False;
   end record;

   overriding procedure Receive
     (Item   : in out Plaintext_Transport;
      Into   : out SSL.Byte_Array;
      Count  : out SSL.Byte_Index;
      Status : out SSL.Transports.Transport_Status);

   overriding procedure Send
     (Item   : in out Plaintext_Transport;
      Data   : SSL.Byte_Array;
      Count  : out SSL.Byte_Index;
      Status : out SSL.Transports.Transport_Status);

   overriding function Description (Item : Plaintext_Transport) return String;

   overriding procedure Receive
     (Item   : in out Plaintext_Transport;
      Into   : out SSL.Byte_Array;
      Count  : out SSL.Byte_Index;
      Status : out SSL.Transports.Transport_Status)
   is
      use type Network.Connections.Read_Status;

      Buffer : Octet_Array (1 .. Natural (Into'Length));
      Last   : Natural;
      Result : Network.Connections.Read_Status;
   begin
      Into := [others => 0];
      Count := 0;

      if Item.Closed or else Item.Under = null then
         Status := SSL.Transports.End_Of_Stream;
         return;
      end if;

      Network.Connections.Read (Item.Under.all, Buffer, Last, Result);

      case Result is
         when Network.Connections.Received =>
            null;

         when Network.Connections.End_Of_Stream =>
            Item.Closed := True;
            Status := SSL.Transports.End_Of_Stream;
            return;

         when Network.Connections.Read_Timed_Out
            | Network.Connections.Read_Cancelled =>
            --  Nothing arrived, and the stream is still there. `ssllib` treats
            --  this as "come back later" rather than as a failure, which is
            --  what lets a deadline belong to the caller instead of to the
            --  protocol driver.
            Status := SSL.Transports.Would_Block;
            return;

         when Network.Connections.Read_Failed =>
            Status := SSL.Transports.Failed;
            return;
      end case;

      for Offset in 0 .. Last - Buffer'First loop
         Into (Into'First + SSL.Byte_Index (Offset)) :=
           SSL.Byte (Buffer (Buffer'First + Offset));
      end loop;

      Count := SSL.Byte_Index (Last - Buffer'First + 1);
      Status := SSL.Transports.Ok;
   end Receive;

   overriding procedure Send
     (Item   : in out Plaintext_Transport;
      Data   : SSL.Byte_Array;
      Count  : out SSL.Byte_Index;
      Status : out SSL.Transports.Transport_Status)
   is
      use type Network.Connections.Write_Status;

      Buffer : Octet_Array (1 .. Natural (Data'Length));
      Result : Network.Connections.Write_Result;
   begin
      Count := 0;

      if Item.Closed or else Item.Under = null then
         Status := SSL.Transports.End_Of_Stream;
         return;
      end if;

      for Offset in Buffer'Range loop
         Buffer (Offset) :=
           Octet (Data (Data'First + SSL.Byte_Index (Offset - Buffer'First)));
      end loop;

      Network.Connections.Write_All (Item.Under.all, Buffer, Result);

      if Result.Status /= Network.Connections.Fully_Written then
         --  A short write is reported as one: the count is exact, and
         --  `ssllib` keeps the remainder queued rather than losing it.
         Count := SSL.Byte_Index (Result.Bytes_Written);
         Status :=
           (if Result.Bytes_Written > 0
            then SSL.Transports.Ok else SSL.Transports.Failed);
         return;
      end if;

      Count := Data'Length;
      Status := SSL.Transports.Ok;
   end Send;

   overriding function Description (Item : Plaintext_Transport) return String is
     ("smtplib plaintext connection"
      & (if Item.Closed then " (closed)" else ""));

   ---------------------------------------------------------------------------
   --  The encrypting connection handed back
   ---------------------------------------------------------------------------

   --  Everything one secured connection owns. The plaintext connection is
   --  owned too: the single-owner rule means the caller hands it over and
   --  closes only what it is given back.
   type Secured_Connection is limited new Network.Connections.Connection with record
      Medium   : aliased Plaintext_Transport;
      Anchors  : aliased SSL.Trust.Snapshot;
      Client   : aliased SSL.Credentials.Credential;
      Policy   : aliased SSL.Configurations.Client_Configuration;
      Session  : SSL.Connections.Connection;
      Shutdown : Smtplib.Tls.Shutdown_Policy :=
        Smtplib.Tls.Bidirectional_Bounded;
      Open     : Boolean := False;
   end record;

   overriding procedure Read
     (Conn   : in out Secured_Connection;
      Into   : out Octet_Array;
      Last   : out Natural;
      Result : out Network.Connections.Read_Status);

   overriding procedure Write_All
     (Conn   : in out Secured_Connection;
      Data   : Octet_Array;
      Result : out Network.Connections.Write_Result);

   overriding procedure Close (Conn : in out Secured_Connection);

   type Secured_Access is access all Secured_Connection;

   procedure Free is
     new Ada.Unchecked_Deallocation (Secured_Connection, Secured_Access);

   overriding procedure Read
     (Conn   : in out Secured_Connection;
      Into   : out Octet_Array;
      Last   : out Natural;
      Result : out Network.Connections.Read_Status)
   is
      Error : SSL.Errors.Error_Information;
      Taken : SSL.Byte_Index;
   begin
      Into := [others => 0];
      Last := Into'First - 1;

      if not Conn.Open then
         Result := Network.Connections.Read_Failed;
         return;
      end if;

      if Into'Length = 0 then
         Result := Network.Connections.Received;
         return;
      end if;

      declare
         Octets : SSL.Byte_Array (1 .. SSL.Byte_Index (Into'Length));
      begin
         SSL.Blocking.Read_Some
           (Conn.Session, Octets, Taken,
            SSL.Clocks.In_Milliseconds (Operation_Timeout_MS), Error);

         if SSL.Errors.Is_Error (Error) then
            Result :=
              (if SSL.Errors.Category_Of (Error) = SSL.Errors.Deadline
               then Network.Connections.Read_Timed_Out
               else Network.Connections.Read_Failed);
            return;
         end if;

         if Taken = 0 then
            --  A clean close: the peer sent close_notify and stopped. A stream
            --  that ended without one is a truncation and arrives above as a
            --  failure instead, which is the distinction that stops a
            --  truncated response from looking complete.
            Result := Network.Connections.End_Of_Stream;
            return;
         end if;

         for Offset in 0 .. Natural (Taken) - 1 loop
            Into (Into'First + Offset) :=
              Octet (Octets (Octets'First + SSL.Byte_Index (Offset)));
         end loop;
         Last := Into'First + Natural (Taken) - 1;
      end;

      Result := Network.Connections.Received;
   end Read;

   overriding procedure Write_All
     (Conn   : in out Secured_Connection;
      Data   : Octet_Array;
      Result : out Network.Connections.Write_Result)
   is
      use type SSL.Transports.Transport_Status;

      Error    : SSL.Errors.Error_Information;
      Status   : SSL.Transports.Transport_Status;
      Deadline : constant SSL.Clocks.Deadline :=
        SSL.Clocks.In_Milliseconds (Operation_Timeout_MS);
   begin
      Result := (Status => Network.Connections.Write_Failed, Bytes_Written => 0);

      if not Conn.Open then
         return;
      end if;

      if Data'Length = 0 then
         Result := (Status => Network.Connections.Fully_Written, Bytes_Written => 0);
         return;
      end if;

      --  Send-only flush. `SSL.Blocking.Write_All` drains with a bidirectional
      --  Step, which also reads the transport; against a peer that stays silent
      --  until it has the whole message (an SMTP server awaiting the DATA
      --  terminator) that read blocks and deadlocks a bulk send. So offer the
      --  plaintext and pump *output* only -- Pump_Output never touches the read
      --  side -- until every octet has reached the transport.
      declare
         Octets : SSL.Byte_Array (1 .. SSL.Byte_Index (Data'Length));
         Cursor : SSL.Byte_Index := 1;               --  next plaintext to offer
         Accepted : SSL.Byte_Index;
      begin
         for Offset in Data'Range loop
            Octets (1 + SSL.Byte_Index (Offset - Data'First)) :=
              SSL.Byte (Data (Offset));
         end loop;

         loop
            Accepted := 0;
            if Cursor <= Octets'Last then
               SSL.Connections.Write_Available
                 (Conn.Session, Octets (Cursor .. Octets'Last), Accepted, Error);
               if SSL.Errors.Is_Error (Error) then
                  return;
               end if;
               Cursor := Cursor + Accepted;
            end if;

            SSL.Connections.Pump_Output (Conn.Session, Status, Error);
            if SSL.Errors.Is_Error (Error) then
               return;
            end if;

            exit when Cursor > Octets'Last
              and then not SSL.Connections.Ready
                             (Conn.Session).Wants_Transport_Write;

            if SSL.Connections.Is_Terminal (Conn.Session) then
               Error := SSL.Connections.Failure_Of (Conn.Session);
               return;
            end if;

            --  Nothing moved this round (engine or transport queue full): wait a
            --  little for writability, bounded by the operation deadline.
            if Accepted = 0 and then Status = SSL.Transports.Would_Block then
               if SSL.Clocks.Has_Expired
                    (Deadline, SSL.Clocks.Current_Monotonic)
               then
                  return;
               end if;
               delay 0.002;
            end if;
         end loop;
      end;

      Result :=
        (Status => Network.Connections.Fully_Written,
         Bytes_Written => Data'Length);
   end Write_All;

   overriding procedure Close (Conn : in out Secured_Connection) is
      use type Smtplib.Tls.Shutdown_Policy;
   begin
      if Conn.Open then
         if Conn.Shutdown /= Smtplib.Tls.No_Close_Notify then
            declare
               Closing : SSL.Errors.Error_Information;
            begin
               --  Bounded either way. Awaiting the peer's close_notify is what
               --  makes a shutdown orderly in both directions, and the policy
               --  says whether this caller cares.
               SSL.Blocking.Shutdown
                 (Conn.Session,
                  SSL.Clocks.In_Milliseconds (5_000),
                  Closing,
                  Await_Peer =>
                    Conn.Shutdown = Smtplib.Tls.Bidirectional_Bounded);
            end;
         end if;

         SSL.Connections.Wipe (Conn.Session);
         Conn.Open := False;
      end if;

      SSL.Credentials.Wipe (Conn.Client);

      --  The plaintext connection is owned by this one, so closing this closes
      --  that. Idempotent, as the interface requires.
      if Conn.Medium.Under /= null then
         Network.Connections.Close (Conn.Medium.Under.all);
         Conn.Medium.Under := null;
      end if;
   end Close;

   ---------------------------------------------------------------------------
   --  Reading files
   ---------------------------------------------------------------------------

   function Read_File (Path : String) return String;

   function Read_File (Path : String) return String is
      Handle : Ada.Text_IO.File_Type;
      Result : Ada.Strings.Unbounded.Unbounded_String;
   begin
      Ada.Text_IO.Open (Handle, Ada.Text_IO.In_File, Path, Form => "shared=no");
      while not Ada.Text_IO.End_Of_File (Handle) loop
         Ada.Strings.Unbounded.Append
           (Result, String'(Ada.Text_IO.Get_Line (Handle) & ASCII.LF));
      end loop;
      Ada.Text_IO.Close (Handle);
      return Ada.Strings.Unbounded.To_String (Result);
   exception
      when others =>
         if Ada.Text_IO.Is_Open (Handle) then
            Ada.Text_IO.Close (Handle);
         end if;
         return "";
   end Read_File;

   ---------------------------------------------------------------------------
   --  The backend
   ---------------------------------------------------------------------------

   function Make return Ssllib_Backend is
   begin
      return (others => <>);
   end Make;

   function Cannot_Disable_Verification_Error return Errors.Error is
     (Smtplib.Tls.Tls_Error
        (Kind        => Errors.Not_Supported,
         Message_Key => "smtplib.tls.verification-cannot-be-disabled",
         Context     =>
           "this backend always verifies the peer chain and the hostname; "
           & "there is no way to disable either"));

   function Capabilities
     (Backend : Ssllib_Backend) return Backend_Capabilities
   is
      pragma Unreferenced (Backend);
   begin
      return
        (Tls_1_2             => True,
         Tls_1_3             => True,
         System_Trust        => True,
         Custom_Trust        => True,
         Client_Certificates => True,
         Channel_Binding     => True,

         --  Not claimed. `ssllib` evaluates stapled OCSP evidence against a
         --  configured policy, but nothing here fetches a response or a CRL,
         --  and a capability declared but not performed is exactly what
         --  Configuration.Finalize's honesty check exists to catch.
         Revocation_Checks   => False,

         --  Not this backend's concern: the network and random backends
         --  declare those.
         others              => False);
   end Capabilities;

   overriding procedure Establish
     (Backend   : in out Ssllib_Backend;
      Plaintext : Network.Connections.Connection_Reference;
      Settings  : Smtplib.Tls.Tls_Settings;
      Hostname  : String;
      Context   : Network.Connections.Operation_Context;
      Secured   : out Network.Connections.Connection_Reference;
      Metadata  : out Smtplib.Tls.Tls_Metadata;
      Status    : out Smtplib.Tls.Handshake_Status)
   is
      pragma Unreferenced (Backend, Context);

      use type SSL.Versions.Protocol_Version;

      package Tls renames Smtplib.Tls;

      Builder : SSL.Configurations.Client_Builder;
      Error   : SSL.Errors.Error_Information;
      Ok      : Boolean;
      Fresh   : Secured_Access;
   begin
      Secured := null;
      Metadata := Tls.No_Metadata;
      Status := Tls.Handshake_Failed;

      --  Honesty first, before a single octet moves.
      --
      --  A caller asking for an unverified connection is asking for something
      --  this backend cannot produce: `ssllib` has no switch for it -- not a
      --  default that can be changed, absent. Reporting Handshake_Unsupported
      --  is the rule from section 15, and it leaves the plaintext connection
      --  untouched for the caller to close.
      if not Tls.Verifies_Peer (Settings)
        or else not Tls.Verifies_Hostname (Settings)
      then
         Status := Tls.Handshake_Unsupported;
         return;
      end if;

      if Plaintext = null or else Hostname'Length = 0 then
         return;
      end if;

      Fresh := new Secured_Connection;
      Fresh.Medium.Under := Plaintext;
      Fresh.Shutdown := Tls.Shutdown (Settings);

      --  TLS 1.3 alone when the caller demands it; otherwise TLS 1.3 with the
      --  restricted TLS 1.2 profile beneath it, which is what a mail server
      --  that has not moved yet still speaks.
      if Tls.Min_Version (Settings) = Tls.Tls_1_3 then
         SSL.Configurations.Secure_Client_Defaults (Builder);
      else
         SSL.Configurations.Modern_Compatibility_Client (Builder);
      end if;

      --  The identity to verify. SNI carries the same name unless the caller
      --  named a different one, which is what a connection through a relay
      --  needs.
      declare
         Name   : SSL.Server_Names.DNS_Name;
         Status_Of : SSL.Server_Names.Name_Status;
         Where  : SSL.Server_Names.IP_Address;
      begin
         if SSL.Server_Names.Looks_Like_Address (Hostname) then
            if not SSL.Server_Names.Parse_Address (Hostname, Where) then
               Free (Fresh);
               return;
            end if;
            SSL.Configurations.Set_Expected_Address (Builder, Where, Ok);
         else
            SSL.Server_Names.Parse (Hostname, Name, Status_Of);
            if not SSL.Server_Names.Is_Present (Name) then
               Free (Fresh);
               return;
            end if;
            SSL.Configurations.Set_Expected_Name (Builder, Name, Ok => Ok);

            if Ok and then Tls.Has_Sni (Settings) then
               declare
                  Indicated : SSL.Server_Names.DNS_Name;
                  Indicated_Status : SSL.Server_Names.Name_Status;
               begin
                  SSL.Server_Names.Parse
                    (Tls.Sni_Server_Name (Settings), Indicated, Indicated_Status);
                  if SSL.Server_Names.Is_Present (Indicated) then
                     SSL.Configurations.Set_Server_Name_Indication
                       (Builder, Indicated, Ok);
                  end if;
               end;
            end if;
         end if;

         if not Ok then
            Free (Fresh);
            return;
         end if;
      end;

      --  Trust.
      case Tls.Trust (Settings) is
         when Tls.System_Trust =>
            SSL.Trust.Load_System_Anchors
              (Fresh.Anchors, SSL.Clocks.Current_UTC,
               SSL.Limits.Default_Limits, Error);

         when Tls.Custom_File =>
            declare
               Bundle : constant String := Read_File (Tls.Trust_Path (Settings));
            begin
               if Bundle'Length = 0 then
                  Free (Fresh);
                  return;
               end if;
               SSL.Trust.Load_Explicit_Anchors
                 (Fresh.Anchors, Bundle, SSL.Clocks.Current_UTC,
                  SSL.Limits.Default_Limits, Error);
            end;

         when Tls.Custom_Dir | Tls.Memory_Store =>
            --  Neither is offered. A directory of anchors would be this
            --  package guessing at a layout, and a memory store is a seam this
            --  backend was never given. Refused as unsupported rather than
            --  silently falling back to the system store, which would trust
            --  more than the caller asked for.
            Free (Fresh);
            Status := Tls.Handshake_Unsupported;
            return;
      end case;

      if SSL.Errors.Is_Error (Error) then
         Free (Fresh);
         return;
      end if;

      SSL.Configurations.Set_Anchors (Builder, Fresh.Anchors'Access, Ok);
      if not Ok then
         Free (Fresh);
         return;
      end if;

      --  A client certificate, when one is configured. The reference names a
      --  PEM file holding the certificate and its key.
      if Tls.Has_Client_Cert (Settings) then
         declare
            Bundle : constant String := Read_File (Tls.Client_Cert (Settings));
         begin
            if Bundle'Length = 0 then
               Free (Fresh);
               return;
            end if;

            --  One file carrying both, which is what the setting names.
            SSL.Credentials.Load_PEM
              (Fresh.Client, Bundle, Bundle, SSL.Limits.Default_Limits, Error);
            if SSL.Errors.Is_Error (Error) then
               Free (Fresh);
               return;
            end if;

            SSL.Configurations.Set_Client_Credential
              (Builder, Fresh.Client'Access, Ok);
            if not Ok then
               Free (Fresh);
               return;
            end if;
         end;
      end if;

      SSL.Configurations.Build (Builder, Fresh.Policy, Error);
      if SSL.Errors.Is_Error (Error) then
         Free (Fresh);
         return;
      end if;

      SSL.Clients.Connect
        (Item   => Fresh.Session,
         Config => Fresh.Policy'Access,
         Medium => Fresh.Medium'Unchecked_Access,
         Now    => SSL.Clocks.Current_UTC,
         Error  => Error);

      if not SSL.Errors.Is_Error (Error) then
         SSL.Blocking.Handshake
           (Fresh.Session,
            SSL.Clocks.In_Milliseconds (Operation_Timeout_MS), Error);
      end if;

      if SSL.Errors.Is_Error (Error) then
         --  A chain that did not validate, a name that did not match, a pin
         --  that was not met: all of them are the peer failing verification,
         --  and the caller's status set makes that its own outcome.
         case SSL.Errors.Category_Of (Error) is
            when SSL.Errors.Certificate | SSL.Errors.Identity
               | SSL.Errors.Revocation | SSL.Errors.Pinning =>
               Status := Tls.Handshake_Verification_Failed;
            when others =>
               Status := Tls.Handshake_Failed;
         end case;

         SSL.Connections.Wipe (Fresh.Session);
         SSL.Credentials.Wipe (Fresh.Client);

         --  The plaintext connection goes back to the caller untouched: this
         --  never owned it, because the handshake never completed.
         Fresh.Medium.Under := null;
         Free (Fresh);
         return;
      end if;

      Fresh.Open := True;

      --  What was negotiated, and the channel binding SCRAM-SHA-256-PLUS
      --  needs. `tls-exporter` is preferred: RFC 9266 defines it for TLS 1.3,
      --  where `tls-unique` does not apply at all.
      declare
         Facts : constant SSL.Connection_Metadata.Metadata :=
           SSL.Connections.Metadata_Of (Fresh.Session);

         Negotiated : constant Tls.Tls_Version :=
           (if SSL.Connection_Metadata.Version (Facts) = SSL.Versions.TLS_1_3
            then Tls.Tls_1_3 else Tls.Tls_1_2);

         Suite : constant String :=
           SSL.Cipher_Suites.Image
             (SSL.Connection_Metadata.Cipher_Suite (Facts));

         Binding      : SSL.Byte_Array
           (1 .. SSL.Channel_Bindings.Exporter_Binding_Length) := [others => 0];
         Binding_Last : Natural := 0;
         Binding_Kind : Tls.Channel_Binding_Kind := Tls.No_Channel_Binding;
         Local        : SSL.Errors.Error_Information;
      begin
         SSL.Channel_Bindings.Exporter_Binding (Fresh.Session, Binding, Local);
         if not SSL.Errors.Is_Error (Local) then
            Binding_Kind := Tls.Tls_Exporter;
            Binding_Last := Natural (Binding'Length);
         end if;

         declare
            Octets : Octet_Array (1 .. Binding_Last);
         begin
            for Index in Octets'Range loop
               Octets (Index) :=
                 Octet (Binding (Binding'First + SSL.Byte_Index (Index - 1)));
            end loop;

            Metadata := Tls.Make_Metadata
              (Negotiated_Version => Negotiated,
               Cipher             => Suite,
               Verification       => Tls.Verification_Succeeded,
               Resumed            => SSL.Connection_Metadata.Resumed (Facts),
               Binding_Kind       => Binding_Kind,
               Binding_Data       => Octets);
         end;
      end;

      Secured := Network.Connections.Connection_Reference (Fresh);
      Status := Tls.Handshake_Ok;
   end Establish;

end Smtplib.Backends.Ssllib_Tls;
