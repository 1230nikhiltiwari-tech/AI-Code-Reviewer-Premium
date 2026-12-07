public class BadCode {

    public static void main(String[] args) {

        String password = "admin123";

        System.out.println("Starting application");

        try {
            int x = 10 / 0;
        } catch (Exception e) {
            System.out.println("Something went wrong");
        }
    }
}