with Smtplib.Errors;

package body Smtplib.Limits is

   --  Smallest usable SMTP command line (RFC 5321 minimum).
   Min_Smtp_Command_Length : constant Limit_Value := 512;

   --  Smallest usable SMTP reply line (RFC 5321 minimum).
   Min_Reply_Line_Length : constant Limit_Value := 512;

   --  Smallest message size worth attempting.
   Min_Message_Size : constant Limit_Value := 1_024;

   ---------------------------
   -- Conservative_Defaults --
   ---------------------------

   function Conservative_Defaults return Resource_Limits is
     (Max_Dns_Results                  => 4,
      Max_Total_Connection_Attempts    => 4,
      Max_Parallel_Connection_Attempts => 2,
      Max_Reply_Line_Length            => 1_000,
      Max_Reply_Line_Count             => 100,
      Max_Total_Reply_Size             => 65_536,
      Max_Capability_Count             => 64,
      Max_Capability_Line_Size         => 1_000,
      Max_Auth_Challenge_Count         => 8,
      Max_Auth_Challenge_Size          => 8_192,
      Max_Auth_Response_Size           => 8_192,
      Max_Recipients                   => 100,
      Max_Pipelined_Commands           => 16,
      Max_Pipelined_Command_Bytes      => 8_192,
      Max_Smtp_Command_Length          => 1_000,
      Max_Header_Count                 => 100,
      Max_Header_Name_Length           => 100,
      Max_Semantic_Header_Length       => 2_000,
      Max_Serialized_Header_Size       => 16_384,
      Max_Mime_Depth                   => 8,
      Max_Total_Mime_Parts             => 100,
      Max_Multipart_Children           => 100,
      Max_Attachments                  => 20,
      Max_Parameters_Per_Field         => 16,
      Max_Message_Size                 => 5_242_880,
      Max_Individual_Part_Size         => 5_242_880,
      Max_In_Memory_Spool_Size         => 262_144,
      Max_Total_Spool_Size             => 10_485_760,
      Max_Spool_File_Count             => 16,
      Max_Retry_Attempts               => 3,
      Max_Pool_Sessions_Total          => 8,
      Max_Pool_Sessions_Per_Key        => 4,
      Max_Async_Queue_Length           => 64,
      Max_Diagnostic_Events            => 256,
      Max_Diagnostic_Text_Length       => 512,
      Max_Causal_Error_Depth           => 8);

   -------------------------------
   -- Normal_Submission_Defaults --
   -------------------------------

   function Normal_Submission_Defaults return Resource_Limits is
     (Max_Dns_Results                  => 8,
      Max_Total_Connection_Attempts    => 6,
      Max_Parallel_Connection_Attempts => 3,
      Max_Reply_Line_Length            => 2_000,
      Max_Reply_Line_Count             => 256,
      Max_Total_Reply_Size             => 262_144,
      Max_Capability_Count             => 128,
      Max_Capability_Line_Size         => 2_000,
      Max_Auth_Challenge_Count         => 16,
      Max_Auth_Challenge_Size          => 16_384,
      Max_Auth_Response_Size           => 16_384,
      Max_Recipients                   => 1_000,
      Max_Pipelined_Commands           => 64,
      Max_Pipelined_Command_Bytes      => 32_768,
      Max_Smtp_Command_Length          => 2_000,
      Max_Header_Count                 => 256,
      Max_Header_Name_Length           => 200,
      Max_Semantic_Header_Length       => 4_000,
      Max_Serialized_Header_Size       => 65_536,
      Max_Mime_Depth                   => 16,
      Max_Total_Mime_Parts             => 500,
      Max_Multipart_Children           => 256,
      Max_Attachments                  => 100,
      Max_Parameters_Per_Field         => 32,
      Max_Message_Size                 => 52_428_800,
      Max_Individual_Part_Size         => 52_428_800,
      Max_In_Memory_Spool_Size         => 1_048_576,
      Max_Total_Spool_Size             => 104_857_600,
      Max_Spool_File_Count             => 64,
      Max_Retry_Attempts               => 5,
      Max_Pool_Sessions_Total          => 32,
      Max_Pool_Sessions_Per_Key        => 8,
      Max_Async_Queue_Length           => 256,
      Max_Diagnostic_Events            => 1_024,
      Max_Diagnostic_Text_Length       => 1_024,
      Max_Causal_Error_Depth           => 8);

   ---------------------------
   -- High_Volume_Defaults --
   ---------------------------

   function High_Volume_Defaults return Resource_Limits is
     (Max_Dns_Results                  => 16,
      Max_Total_Connection_Attempts    => 10,
      Max_Parallel_Connection_Attempts => 4,
      Max_Reply_Line_Length            => 4_000,
      Max_Reply_Line_Count             => 512,
      Max_Total_Reply_Size             => 1_048_576,
      Max_Capability_Count             => 256,
      Max_Capability_Line_Size         => 4_000,
      Max_Auth_Challenge_Count         => 32,
      Max_Auth_Challenge_Size          => 32_768,
      Max_Auth_Response_Size           => 32_768,
      Max_Recipients                   => 10_000,
      Max_Pipelined_Commands           => 256,
      Max_Pipelined_Command_Bytes      => 131_072,
      Max_Smtp_Command_Length          => 4_000,
      Max_Header_Count                 => 512,
      Max_Header_Name_Length           => 200,
      Max_Semantic_Header_Length       => 8_000,
      Max_Serialized_Header_Size       => 131_072,
      Max_Mime_Depth                   => 24,
      Max_Total_Mime_Parts             => 2_000,
      Max_Multipart_Children           => 1_000,
      Max_Attachments                  => 500,
      Max_Parameters_Per_Field         => 64,
      Max_Message_Size                 => 209_715_200,
      Max_Individual_Part_Size         => 209_715_200,
      Max_In_Memory_Spool_Size         => 4_194_304,
      Max_Total_Spool_Size             => 1_073_741_824,
      Max_Spool_File_Count             => 256,
      Max_Retry_Attempts               => 8,
      Max_Pool_Sessions_Total          => 128,
      Max_Pool_Sessions_Per_Key        => 16,
      Max_Async_Queue_Length           => 1_024,
      Max_Diagnostic_Events            => 4_096,
      Max_Diagnostic_Text_Length       => 2_048,
      Max_Causal_Error_Depth           => 8);

   --------------
   -- Validate --
   --------------

   function Validate (Limits : Resource_Limits) return Validation_Results.Result
   is
      function Reject (Key : String) return Validation_Results.Result is
        (Validation_Results.Failure
           (Errors.Make
              (Kind        => Errors.Invalid_Input,
               Domain      => Errors.Configuration_Domain,
               Phase       => Errors.Configuration_Phase,
               Message_Key => Key)));
   begin
      if Limits.Max_In_Memory_Spool_Size > Limits.Max_Total_Spool_Size then
         return Reject ("smtplib.configuration.spool-memory-exceeds-total");
      end if;

      if Limits.Max_Pool_Sessions_Per_Key > Limits.Max_Pool_Sessions_Total then
         return Reject ("smtplib.configuration.sessions-per-key-exceeds-total");
      end if;

      if Limits.Max_Parallel_Connection_Attempts
        > Limits.Max_Total_Connection_Attempts
      then
         return Reject ("smtplib.configuration.parallel-exceeds-total-attempts");
      end if;

      if Limits.Max_Reply_Line_Length > Limits.Max_Total_Reply_Size then
         return Reject ("smtplib.configuration.reply-line-exceeds-total");
      end if;

      if Limits.Max_Smtp_Command_Length < Min_Smtp_Command_Length then
         return Reject ("smtplib.configuration.command-length-too-small");
      end if;

      if Limits.Max_Reply_Line_Length < Min_Reply_Line_Length then
         return Reject ("smtplib.configuration.reply-line-too-small");
      end if;

      if Limits.Max_Message_Size < Min_Message_Size then
         return Reject ("smtplib.configuration.message-size-too-small");
      end if;

      return Validation_Results.Success (Limits);
   end Validate;

end Smtplib.Limits;
