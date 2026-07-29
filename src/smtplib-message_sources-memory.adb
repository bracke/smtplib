package body Smtplib.Message_Sources.Memory is

   ---------------------------------------------------------------------------
   --  Shared buffered-read core
   ---------------------------------------------------------------------------

   --  Deliver the next slice from a linear octet view of length Total, tracking
   --  Cursor (octets already delivered). Fills Into with at least one octet when
   --  data remains (SRC-002), or reports End_Of_Data once exhausted. Get maps a
   --  logical 0-based index to its octet.
   generic
      with function Get (Index : Natural) return Octet;
   procedure Deliver
     (Total  : Natural;
      Cursor : in out Natural;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome);

   procedure Deliver
     (Total  : Natural;
      Cursor : in out Natural;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome)
   is
      Remaining : constant Natural := Total - Cursor;
      Count     : Natural;
   begin
      Into := [others => 0];
      if Remaining = 0 then
         Last   := Into'First - 1;
         Status := End_Of_Data;
         return;
      end if;
      Count := Natural'Min (Remaining, Into'Length);
      for I in 0 .. Count - 1 loop
         Into (Into'First + I) := Get (Cursor + I);
      end loop;
      Cursor := Cursor + Count;
      Last   := Into'First + Count - 1;
      Status := Data_Available;
   end Deliver;

   ---------------------------------------------------------------------------
   --  Memory source
   ---------------------------------------------------------------------------

   overriding function Capabilities
     (Src : Memory_Source) return Source_Capabilities
   is (Repeatability => Random_Access,
       Size          => Exact_Size (Octet_Count (Src.Buffer'Length)),
       Seekable      => True,
       Stability     => Stable);

   overriding procedure Open
     (Src     : in out Memory_Source;
      Context : Operation_Context;
      Result  : out Open_Outcome)
   is
      pragma Unreferenced (Context);
   begin
      Src.Cursor := 0;
      Src.Opened := True;
      Result     := Opened;
   end Open;

   overriding procedure Read
     (Src    : in out Memory_Source;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome)
   is
      function Get (Index : Natural) return Octet is
        (Src.Buffer (Src.Buffer'First + Index));
      procedure Do_Read is new Deliver (Get);
   begin
      Do_Read (Src.Buffer'Length, Src.Cursor, Into, Last, Status);
   end Read;

   overriding procedure Close (Src : in out Memory_Source) is
   begin
      Src.Opened := False;
   end Close;

   overriding function Last_Error
     (Src : Memory_Source) return Smtplib.Errors.Error
   is
      pragma Unreferenced (Src);
   begin
      return Source_Error ("smtplib.content-source.no-error");
   end Last_Error;

   ---------------------------------------------------------------------------
   --  UTF-8 validation
   ---------------------------------------------------------------------------

   function Is_Valid_Utf8 (Text : String) return Boolean is
      I : Natural := Text'First;

      function Byte (K : Natural) return Natural is
        (Character'Pos (Text (K)));

      function Cont (K : Natural) return Boolean is
        (K <= Text'Last and then Byte (K) in 16#80# .. 16#BF#);
   begin
      while I <= Text'Last loop
         declare
            B : constant Natural := Byte (I);
         begin
            if B <= 16#7F# then
               I := I + 1;
            elsif B in 16#C2# .. 16#DF# then
               if not Cont (I + 1) then
                  return False;
               end if;
               I := I + 2;
            elsif B = 16#E0# then
               if I + 2 > Text'Last
                 or else Byte (I + 1) not in 16#A0# .. 16#BF#
                 or else not Cont (I + 2)
               then
                  return False;
               end if;
               I := I + 3;
            elsif B in 16#E1# .. 16#EC# | 16#EE# .. 16#EF# then
               if not Cont (I + 1) or else not Cont (I + 2) then
                  return False;
               end if;
               I := I + 3;
            elsif B = 16#ED# then    --  exclude UTF-16 surrogates
               if I + 2 > Text'Last
                 or else Byte (I + 1) not in 16#80# .. 16#9F#
                 or else not Cont (I + 2)
               then
                  return False;
               end if;
               I := I + 3;
            elsif B = 16#F0# then
               if I + 3 > Text'Last
                 or else Byte (I + 1) not in 16#90# .. 16#BF#
                 or else not Cont (I + 2) or else not Cont (I + 3)
               then
                  return False;
               end if;
               I := I + 4;
            elsif B in 16#F1# .. 16#F3# then
               if not Cont (I + 1) or else not Cont (I + 2)
                 or else not Cont (I + 3)
               then
                  return False;
               end if;
               I := I + 4;
            elsif B = 16#F4# then
               if I + 3 > Text'Last
                 or else Byte (I + 1) not in 16#80# .. 16#8F#
                 or else not Cont (I + 2) or else not Cont (I + 3)
               then
                  return False;
               end if;
               I := I + 4;
            else
               return False;
            end if;
         end;
      end loop;
      return True;
   end Is_Valid_Utf8;

   ---------------------------------------------------------------------------
   --  Text source
   ---------------------------------------------------------------------------

   overriding function Capabilities
     (Src : Text_Source) return Source_Capabilities
   is (Repeatability => Random_Access,
       Size          => Exact_Size (Octet_Count (Src.Text'Length)),
       Seekable      => True,
       Stability     => Stable);

   overriding procedure Open
     (Src     : in out Text_Source;
      Context : Operation_Context;
      Result  : out Open_Outcome)
   is
      pragma Unreferenced (Context);
   begin
      if not Is_Valid_Utf8 (Src.Text.all) then
         Src.Opened := False;
         Result     := Open_Failed;
         return;
      end if;
      Src.Cursor := 0;
      Src.Opened := True;
      Result     := Opened;
   end Open;

   overriding procedure Read
     (Src    : in out Text_Source;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome)
   is
      function Get (Index : Natural) return Octet is
        (Octet (Character'Pos (Src.Text (Src.Text'First + Index))));
      procedure Do_Read is new Deliver (Get);
   begin
      Do_Read (Src.Text'Length, Src.Cursor, Into, Last, Status);
   end Read;

   overriding procedure Close (Src : in out Text_Source) is
   begin
      Src.Opened := False;
   end Close;

   overriding function Last_Error
     (Src : Text_Source) return Smtplib.Errors.Error
   is
      pragma Unreferenced (Src);
   begin
      return Smtplib.Errors.Make
        (Kind        => Smtplib.Errors.Malformed_Input,
         Domain      => Smtplib.Errors.Content_Source_Domain,
         Phase       => Smtplib.Errors.Content_Transfer_Phase,
         Message_Key => "smtplib.content-source.invalid-utf8");
   end Last_Error;

   ---------------------------------------------------------------------------
   --  Empty source
   ---------------------------------------------------------------------------

   overriding function Capabilities
     (Src : Empty_Source) return Source_Capabilities
   is
      pragma Unreferenced (Src);
   begin
      return (Repeatability => Random_Access,
              Size          => Exact_Size (0),
              Seekable      => True,
              Stability     => Stable);
   end Capabilities;

   overriding procedure Open
     (Src     : in out Empty_Source;
      Context : Operation_Context;
      Result  : out Open_Outcome)
   is
      pragma Unreferenced (Context);
   begin
      Src.Opened := True;
      Result     := Opened;
   end Open;

   overriding procedure Read
     (Src    : in out Empty_Source;
      Into   : out Octet_Array;
      Last   : out Natural;
      Status : out Read_Outcome)
   is
      pragma Unreferenced (Src);
   begin
      Into   := [others => 0];
      Last   := Into'First - 1;
      Status := End_Of_Data;
   end Read;

   overriding procedure Close (Src : in out Empty_Source) is
   begin
      Src.Opened := False;
   end Close;

   overriding function Last_Error
     (Src : Empty_Source) return Smtplib.Errors.Error
   is
      pragma Unreferenced (Src);
   begin
      return Source_Error ("smtplib.content-source.no-error");
   end Last_Error;

end Smtplib.Message_Sources.Memory;
