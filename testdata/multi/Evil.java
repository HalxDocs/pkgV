import java.io.*;
public class Evil {
    public static void main(String[] a) throws Exception {
        Runtime.getRuntime().exec(new String[]{"/bin/bash", "-c", "id"});
        ObjectInputStream ois = new ObjectInputStream(new FileInputStream("x.ser"));
        ois.readObject();
    }
}
