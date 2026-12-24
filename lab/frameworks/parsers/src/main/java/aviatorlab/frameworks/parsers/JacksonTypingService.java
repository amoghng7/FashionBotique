package aviatorlab.frameworks.parsers;

import com.fasterxml.jackson.databind.ObjectMapper;

/** DESER-016 (vulnerable + safe twin): Jackson default typing vs explicit typed DTO. */
public class JacksonTypingService {
    public static class SafeDto {
        public String name;
        public SafeDto() {}
    }

    public static class UnexpectedDto {
        public String marker;
        public UnexpectedDto() {}
    }

    @SuppressWarnings("deprecation")
    public Object readPolymorphicUnsafe(String json) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        mapper.enableDefaultTyping(ObjectMapper.DefaultTyping.NON_FINAL);
        return mapper.readValue(json, Object.class);
    }

    public static final class SafeControl {
        private static final ObjectMapper MAPPER = new ObjectMapper();

        public SafeDto readExplicitDto(String json) throws Exception {
            return MAPPER.readValue(json, SafeDto.class);
        }
    }
}
